"""
Offline tests for resolver.py.

These build real DNS response packets byte-by-byte and feed them to the
resolver in place of the network, simulating root -> TLD -> authoritative
servers. Run with:  python -m unittest -v
"""

import socket
import struct
import unittest
from unittest import mock

import resolver as r

# helpers to build fake dns response(offline)

def rr(name, rtype, data, ttl=300):
    if rtype == r.TYPE_A:
        rdata = socket.inet_aton(data)
    elif rtype == r.TYPE_AAAA:
        rdata = socket.inet_pton(socket.AF_INET6, data)
    else:
        rdata= r.encode_name(data)
    return r.encode_name(name) + struct.pack("!HHIH", rtype, r.CLASS_IN, ttl, len(rdata)) + rdata


def response(qname, qtype, answers=(), authority=(), additional=(), rcode=0, qid=0):
    flags = 0x8000 | rcode
    header = struct.pack("!HHHHHH", qid, flags, 1, len(answers), len(authority), len(additional))
    question = r.encode_name(qname) + struct.pack("!HH", qtype, r.CLASS_IN)
    return header + question + b"".join(answers) + b"".join(authority) + b"".join(additional)

## Our internet class that maps and simulates responses from the network. 
## It is used to replace send_query in the resolver. It checks if the server ip generates expected queries and returns the corresponding raw respones. 

class InternetTest:
    """Maps (serer_ip, qname) -> raw response bytes; stands in for send_query."""

    def __init__(self, table):
        self.table = table
        self.calls = []

    def __call__(self, server_ip, qname, qtype):
        self.calls.append((server_ip, qname, qtype))
        key = (server_ip, qname) if (server_ip, qname) in self.table else ("*root*", qname)

        if key[0] == "*root*" and server_ip not in r.ROOT_SERVERS.values():
            raise OSError(f"unexpected query to {server_ip} for {qname}")
        return r.parse_message(self.table[key])

### Our tests 

## Packet tests: test encode_name, build_query_layout, decode_compressed_name, compression_loop_detected.
class PacketTests(unittest.TestCase):
    def test_encode_name(self):
        self.assertEqual(r.encode_name("www.example.com"), b"\x03www\x07example\x03com\x00")
        self.assertAlmostEqual(r.encode_name("a" * 63 + ".com"), b"\x3f" + b"a" * 63 + b"\x03com\x00")

    def test_build_query_layout(self):
        qid, pkt = r.build_query("example.com", r.TYPE_A)
        self.assertEqual(struct.unpack("!HHHHHH", pkt[:12]), (qid, 0, 1, 0, 0, 0))
        self.assertEqual(pkt.endswith(b"\x07example\x03com\x00\x00\x01\x00\x01"), True)

    def test_decode_compressed_name(self):
        pkt = b"\x00" * 12 + b"\x07example\x03com\x00" + b"\x03www\xC0\x0C"

        name, offset = r.decode_name(pkt, 25)
        self.assertEqual(name, "www.example.com.")
        self.assertEqual(offset, len(pkt))

    def test_compression_loop_detected(self):
        pkt = b"\x00" *12 + b"\xC0\x0C" * 2
        with self.assertRaises(r.ResolverError):
            r.decode_name(pkt, 12)
## resolution tests: test the resolver's ability to follow referrals, glue records, and CNAMEs.

class ResolutionTests(unittest.TestCase):
    def run_with(self, table, host, qtype=r.TYPE_A):
        internet = InternetTest(table)
        with mock.patch.object(r, "send_query", internet):
            result = r.Resolver(verbose=False).resolve(host, qtype)
        return result, internet

    def test_root_tld_authoritative_with_glue(self):
        table = {
            ("*root*", "www.example.com."): response(
                "www.example.com.", r.TYPE_A,
                authority=[rr("com.", r.TYPE_NS, "a.gtld-servers.net")],
                additional=[rr("a.gtld-servers.net", r.TYPE_A, "192.5.6.30")]),
            ("192.5.6.30", "www.example.com."): response(
                "www.example.com.", r.TYPE_A,
                authority=[rr("example.com.", r.TYPE_NS, "ns1.example.com")],
                additional=[rr("ns1.example.com", r.TYPE_A, "10.0.0.53")]),
            ("10.0.0.53", "www.example.com."): response(
                "www.example.com.", r.TYPE_A,
                answers=[rr("www.example.com.", r.TYPE_A, "93.184.215.14")]),
        }

        ips, internet = self.run_with(table, "www.example.com")
        self.assertEqual(ips, ["93.184.215.14"])
        self.assertEqual([c[0] for c in internet.calls][1:], ["192.5.6.30", "10.0.0.53"]) 

    def test_referral_without_glue(self):
        table = {
            ("*root*", "site.org."): response(
                "site.org.", r.TYPE_A,
                authority=[rr("org.", r.TYPE_NS, "a0.org-servers.info")],
                additional=[rr("a0.org-servers.info", r.TYPE_A, "199.19.56.1")]),
            ("199.19.56.1", "site.org."): response(
                "site.org.", r.TYPE_A,
                authority=[rr("site.org.", r.TYPE_NS, "ns.dnshost.net")]),
            ("*root*", "ns.dnshost.net."): response(
                "ns.dnshost.net.", r.TYPE_A,
                authority=[rr("net.", r.TYPE_NS, "a.gtld-servers.net")],
                additional=[rr("a.gtld-servers.net", r.TYPE_A, "192.5.6.30")]),
            ("192.5.6.30", "ns.dnshost.net."): response(
                "ns.dnshost.net.", r.TYPE_A,
                answers=[rr("ns.dnshost.net.", r.TYPE_A, "10.9.9.9")]),
            ("10.9.9.9", "site.org."): response(
                "site.org.", r.TYPE_A, answers=[rr("site.org.", r.TYPE_A, "203.0.113.7")]),
        }  

        ips, _ = self.run_with(table, "site.org")
        self.assertEqual(ips, ["203.0.113.7"])     

    def test_cname_with_target_in_same_answer(self):
        table = {
            ("*root*", "www.example.com."): response(
                "www.example.com.", r.TYPE_A,
                answers=[rr("www.example.com.", r.TYPE_CNAME, "example.com")]),
            ("*root*", "example.com."): response(
                "example.com.", r.TYPE_A,
                answers=[rr("example.com.", r.TYPE_A, "93.184.215.14")]),
        }

        ips, _ = self.run_with(table, "www.example.com")
        self.assertEqual(ips, ["93.184.215.14"])
    
    def test_cname_requires_new_lookup(self):
        table = {
            ("*root*", "www.shop.com."): response(
                "www.shop.com.", r.TYPE_A,
                answers=[rr("www.shop.com.", r.TYPE_CNAME, "shop.cdn.net")]),
            ("*root*", "shop.cdn.net."): response(
                "shop.cdn.net.", r.TYPE_A, answers=[rr("shop.cdn.net.", r.TYPE_A, "198.51.100.2")]),
        }
        ips, _ = self.run_with(table, "www.shop.com")
        self.assertEqual(ips, ["198.51.100.2"])

    def test_aaaa(self):
        table = {("*root*", "v6.test."): response(
            "v6.test.", r.TYPE_AAAA, answers=[rr("v6.test.", r.TYPE_AAAA, "2001:db8::1")])}
        ips, _ = self.run_with(table, "v6.test", r.TYPE_AAAA)
        self.assertEqual(ips, ["2001:db8::1"])

    def test_nxdomain(self):
        table = {("*root*", "nope.invalid."): response("nope.invalid.", r.TYPE_A, rcode=3)}
        with self.assertRaisesRegex(r.ResolverError, "does not exist"):
            self.run_with(table, "nope.invalid")

## CLITests: test the command line interface of resolver.py.
class CliTests(unittest.TestCase):
    def test_hostname_from_url(self):
        self.assertEqual(r.hostname_from("https://www.Wikipedia.org:443/wiki/DNS?x=1"),
                         "www.wikipedia.org")
        self.assertEqual(r.hostname_from("github.com/user/repo"), "github.com")


if __name__ == "__main__":
    unittest.main()


    
