#!/usr/bin/env python3
"""Minimal UDP DNS server for the pathwhy lab.

Usage: dns_sentinel.py ADDR PORT NAME IP [MARKER TOKEN]

Answers an A query for NAME (case-insensitive) with IP, and returns NXDOMAIN for
everything else. It exists so the resolved spike can PROVE isolation: the private
systemd-resolved's only upstream is this server, which answers a sentinel name
that the host's resolver does not know. If a query inside the lab returns IP, it
reached the private resolved; if it returns NXDOMAIN or a different answer, it
leaked to the host.

MARKER and TOKEN are unused by logic; they sit in argv so the lab's cleanup can
verify process ownership. This is lab code, not a hardened resolver.
"""
import socket
import struct
import sys


def parse_qname(data, off):
    labels = []
    while True:
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0:  # compression pointer; not expected in a question
            off += 2
            break
        off += 1
        labels.append(data[off:off + ln].decode("ascii", "replace"))
        off += ln
    return ".".join(labels), off


def build_response(req, name, ip):
    if len(req) < 12:
        return None
    (txid,) = struct.unpack(">H", req[:2])
    qname, qend = parse_qname(req, 12)
    qtype, qclass = struct.unpack(">HH", req[qend:qend + 4])
    question = req[12:qend + 4]

    match = qname.lower().rstrip(".") == name.lower().rstrip(".") and qtype == 1
    # flags: response(0x8000) + AA(0x0400) + RD/RA(0x0100); rcode 0 or NXDOMAIN(3)
    flags = 0x8580 if match else 0x8583
    ancount = 1 if match else 0
    header = struct.pack(">HHHHHH", txid, flags, 1, ancount, 0, 0)
    if not match:
        return header + question
    answer = struct.pack(">HHHIH", 0xC00C, 1, 1, 30, 4) + socket.inet_aton(ip)
    return header + question + answer


def main():
    if len(sys.argv) < 5:
        print("usage: dns_sentinel.py ADDR PORT NAME IP [MARKER TOKEN]", file=sys.stderr)
        return 2
    addr, port, name, ip = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    while True:
        req, peer = s.recvfrom(2048)
        resp = build_response(req, name, ip)
        if resp:
            s.sendto(resp, peer)


if __name__ == "__main__":
    sys.exit(main() or 0)
