#!/usr/bin/env python3
"""Helpers for bench.sh: turn tool output on stdin into CSV fields.

    iperf3 -J ... | benchparse.py iperf   ->  mbps,retransmits
    ping -q ...   | benchparse.py ping    ->  rtt_avg_ms,rtt_mdev_ms,loss_pct
"""
import json
import re
import sys

NAN = "nan"


def iperf(text):
    try:
        d = json.loads(text)
    except ValueError:
        return f"{NAN},{NAN}"
    if "error" in d:
        return f"{NAN},{NAN}"
    end = d.get("end", {})
    s = end.get("sum_received") or end.get("sum")
    if not s:
        return f"{NAN},{NAN}"
    retr = end.get("sum_sent", {}).get("retransmits", "")
    return f"{s['bits_per_second'] / 1e6:.1f},{retr}"


def ping(text):
    loss = re.search(r"([\d.]+)% packet loss", text)
    rtt = re.search(r"= [\d.]+/([\d.]+)/[\d.]+/([\d.]+) ms", text)
    avg, mdev = (rtt.group(1), rtt.group(2)) if rtt else (NAN, NAN)
    return f"{avg},{mdev},{loss.group(1) if loss else NAN}"


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("iperf", "ping"):
        sys.exit(__doc__)
    print({"iperf": iperf, "ping": ping}[sys.argv[1]](sys.stdin.read()))
