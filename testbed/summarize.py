#!/usr/bin/env python3
"""Summarize a bench.sh CSV: median per (profile, path, test), and Marevo
relative to the direct path and to WireGuard.

    python3 testbed/summarize.py results/bench-....csv
"""
import csv
import math
import statistics
import sys
from collections import defaultdict


def num(s):
    try:
        v = float(s)
        return None if math.isnan(v) else v
    except (TypeError, ValueError):
        return None


def median(xs):
    xs = [x for x in xs if x is not None]
    return statistics.median(xs) if xs else None


def fmt(v, digits=1):
    return "—" if v is None else f"{v:.{digits}f}"


def main(path):
    tput = defaultdict(list)   # (profile, path, test) -> [mbps]
    retr = defaultdict(list)
    rtt = defaultdict(list)    # (profile, path) -> [avg ms]
    loss = defaultdict(list)
    profiles, paths = [], []

    with open(path) as f:
        for row in csv.DictReader(f):
            p, n, t = row["profile"], row["path"], row["test"]
            if p not in profiles:
                profiles.append(p)
            if n not in paths:
                paths.append(n)
            if t == "ping":
                rtt[(p, n)].append(num(row["rtt_avg_ms"]))
                loss[(p, n)].append(num(row["loss_pct"]))
            else:
                tput[(p, n, t)].append(num(row["mbps"]))
                retr[(p, n, t)].append(num(row["retransmits"]))

    tests = ["up", "down", "up4"]
    print(f"{'profile':<9} {'path':<10} {'RTT ms':>7} {'loss%':>6} "
          + " ".join(f"{t + ' Mbit/s':>12}" for t in tests)
          + f" {'retr(up)':>9}")
    for p in profiles:
        for n in paths:
            if not any((p, n, t) in tput for t in tests):
                continue
            cells = " ".join(f"{fmt(median(tput[(p, n, t)])):>12}" for t in tests)
            print(f"{p:<9} {n:<10} {fmt(median(rtt[(p, n)]), 2):>7} "
                  f"{fmt(median(loss[(p, n)])):>6} {cells} "
                  f"{fmt(median(retr[(p, n, 'up')]), 0):>9}")
        print()

    # Marevo relative to the others, per profile and test.
    for ref in ("direct", "wireguard"):
        if ref not in paths or "marevo" not in paths:
            continue
        print(f"marevo / {ref} (throughput, median):")
        for p in profiles:
            parts = []
            for t in tests:
                m, r = median(tput[(p, "marevo", t)]), median(tput[(p, ref, t)])
                parts.append(f"{t} {fmt(100 * m / r, 0)}%" if m and r else f"{t} —")
            print(f"  {p:<9} " + "  ".join(parts))
        print()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
