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

def rr(name, rtype, data, qtype, ttl=300):
    if rtype == r.TYPE_A:
        rdata = socket.inet_aton(data)
        rtype.parse_data_socket(data)
    elif rtype == r.TYPE_AAAA:
        rdata = socket.inet_pton(socket.AF_INET6, data)
        qtype.parse_data_socket(data)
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
        self.assertEqual(struct.unpack("HHHHHH", pkt[:12]), (qid, 0, 1, 0, 0, 0))

    self.assertEqual(pkt.endswith(b"\x07example\x03com\x00\x00\x01\x00\x01"), True)

    def test_decode_compressed_name(self):
        pkt = b"\00" * 12 + b"\x07example\x03com\x00\x00\x01\x00\x01" + b"\xC0\x0C"

        name, offset = r.decode_name(pkt, 23)
        self.assertEqual(name, "www.example.com")
        self.assertEqual(offset, len(pkt))

    def test_compression_loop_detected(self):
        pkt = b"\x00" *12 + b"\xC0\x0C" * 2
        with self.assertRaises(r.ResolverError):
            r.decode_name(pkt, 12)
## resolution tests. 


    
