#!/usr/bin/env python3
"""pcap -> CSV of per-packet features for traffic analysis.

    python3 extract.py tunnel.pcap --client 192.168.252.3 -o tunnel.csv

Columns: ts, dir (c2s | s2c), proto, ip_len, payload_len, wire_len.
Direction needs --client (the capturing side's peer that initiates, i.e.
the VPN client) and/or --server; a packet from the client is c2s. Without
either, direction is left blank and only sizes are usable.

Only TCP/UDP packets are kept by default (--all keeps everything).
"""
import argparse
import csv
import sys

import pcap


def direction(p, client, server):
    if client:
        if p.src == client:
            return "c2s"
        if p.dst == client:
            return "s2c"
    if server:
        if p.dst == server:
            return "c2s"
        if p.src == server:
            return "s2c"
    return ""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("-o", "--out", default="-", help="CSV output (default stdout)")
    ap.add_argument("--client", help="VPN client IP (as seen in the capture)")
    ap.add_argument("--server", help="node IP (as seen in the capture)")
    ap.add_argument("--port", type=int, help="keep only packets on this TCP/UDP port")
    ap.add_argument("--all", action="store_true", help="keep non-TCP/UDP packets too")
    a = ap.parse_args()

    out = sys.stdout if a.out == "-" else open(a.out, "w", newline="")
    w = csv.writer(out)
    w.writerow(["ts", "dir", "proto", "ip_len", "payload_len", "wire_len"])
    n = 0
    try:
        for p in pcap.read(a.pcap):
            if not a.all and p.proto == "other":
                continue
            if a.port and a.port not in (p.sport, p.dport):
                continue
            w.writerow([f"{p.ts:.6f}", direction(p, a.client, a.server), p.proto,
                        p.ip_len, p.payload_len, p.wire_len])
            n += 1
    except pcap.PcapError as e:
        sys.exit(f"extract: {e}")
    if out is not sys.stdout:
        out.close()
    print(f"extract: {n} packets -> {a.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
