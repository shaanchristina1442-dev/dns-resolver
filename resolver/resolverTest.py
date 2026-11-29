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

