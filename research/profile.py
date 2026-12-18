#!/usr/bin/env python3
"""Distill a traffic-shape profile from a capture CSV.

Reads the CSV produced by extract.py (columns: ts, dir, proto, ip_len,
payload_len, wire_len) and emits a profile.toml in the format read by
internal/obfs/profile: per-direction size buckets and inter-arrival
quantiles. This closes the loop with the measurement harness — capture a
cover service, distill it here, point a module at the result, then measure
closeness back against the same cover with analyze.py.

Usage:
    python3 profile.py cover.csv -o nextcloud.toml --name nextcloud-webdav

Units. Sizes are taken from ip_len (the IP packet length, no link-layer
header) and the profile is emitted with unit = "ip", so the Go side pads
the *IP* size of a Marevo packet onto the bucket — the same quantity
analyze.py compares by default. wire_len (orig_len on the capture link)
is not used: it includes the L2 header of whatever link the capture was
taken on, which is not a property of the cover service.

Size buckets are the upper edges of a few quantile bins of ip_len per
direction, so a handful of buckets cover the bulk of the mass. Inter-arrival
quantiles are taken from the gaps between consecutive packets in each
direction, at the probability levels in IAT_Q; those levels are emitted
next to the values (levels = [...]) so the shaper's sampler inverts the
right CDF. This is a starting point to hand-tune, not a final profile.
"""
import argparse
import csv
import sys

# Largest IP packet; bucket bounds are clamped to this. Matches
# profile.DefaultIPMTU on the Go side.
DEFAULT_MTU = 1500
# Quantile positions for size buckets and for inter-arrival. IAT_Q is
# emitted as the profile's levels, so it may be any strictly ascending
# grid in [0, 1]; denser in the tails than the old uniform assumption.
SIZE_Q = [0.25, 0.5, 0.75, 0.95, 1.0]
IAT_Q = [0.01, 0.05, 0.1, 0.25, 0.5, 0.75, 0.9, 0.95, 0.99]


def quantile(sorted_vals, q):
    """Nearest-rank quantile of an already-sorted list."""
    if not sorted_vals:
        return 0
    if q <= 0:
        return sorted_vals[0]
    if q >= 1:
        return sorted_vals[-1]
    idx = int(round(q * (len(sorted_vals) - 1)))
    return sorted_vals[idx]


def read_csv(path):
    sizes = {"c2s": [], "s2c": []}
    times = {"c2s": [], "s2c": []}
    with open(path, newline="") as f:
        r = csv.DictReader(f)
        for row in r:
            d = row.get("dir", "").strip()
            if d not in sizes:
                continue
            try:
                n = int(row["ip_len"])
                ts = float(row["ts"])
            except (KeyError, ValueError):
                continue
            if n > 0:
                sizes[d].append(n)
            times[d].append(ts)
    return sizes, times


def size_buckets(vals, mtu):
    """A few bucket upper bounds from size quantiles, deduped and clamped.

    The top bucket is always MTU and is a catch-all: any packet larger than
    the previous bound (including ones at or above MTU) counts toward it, so
    no mass is lost and the weights sum to 1.
    """
    if not vals:
        return []
    vals = sorted(vals)
    bounds = []
    for q in SIZE_Q:
        b = min(quantile(vals, q), mtu)
        # The strict "< mtu" also guards against a duplicate MTU bound:
        # SIZE_Q includes 1.0, whose quantile clamps to mtu, and mtu is
        # appended unconditionally below. Do not relax this to "<= mtu".
        if 0 < b < mtu and b not in bounds:
            bounds.append(b)
    bounds.sort()
    bounds.append(mtu)  # final catch-all bound
    out = []
    prev = 0
    n = len(vals)
    for i, b in enumerate(bounds):
        last = i == len(bounds) - 1
        # The final bucket catches everything above prev (packets >= MTU too);
        # earlier buckets count prev < v <= b.
        if last:
            cnt = sum(1 for v in vals if v > prev)
        else:
            cnt = sum(1 for v in vals if prev < v <= b)
        out.append((b, round(cnt / n, 4)))
        prev = b
    return out


def iat_quantiles(ts):
    """Ascending inter-arrival quantiles (ms) from packet timestamps."""
    if len(ts) < 2:
        return []
    ts = sorted(ts)
    gaps = sorted((ts[i + 1] - ts[i]) * 1000.0 for i in range(len(ts) - 1))
    qs = []
    for q in IAT_Q:
        qs.append(round(quantile(gaps, q), 4))
    # enforce ascending (floating dups are fine, the Go validator allows ==)
    for i in range(1, len(qs)):
        if qs[i] < qs[i - 1]:
            qs[i] = qs[i - 1]
    return qs


def emit(name, mtu, sizes, times, out):
    w = out.write
    w(f'name = "{name}"\n')
    w(f"mtu  = {mtu}\n")
    w('mode = "nearest"\n')
    w('unit = "ip"\n')
    for d in ("c2s", "s2c"):
        for upto, weight in size_buckets(sizes[d], mtu):
            w(f"\n[[size.{d}.bucket]]\n")
            w(f"upto = {upto}\n")
            w(f"weight = {weight}\n")
    for d in ("c2s", "s2c"):
        qs = iat_quantiles(times[d])
        if qs:
            w(f"\n[iat.{d}]\n")
            w("quantiles_ms = [" + ", ".join(str(q) for q in qs) + "]\n")
            w("levels       = [" + ", ".join(str(q) for q in IAT_Q) + "]\n")


def main():
    ap = argparse.ArgumentParser(description="distill a profile.toml from a capture CSV")
    ap.add_argument("csv", help="capture CSV from extract.py")
    ap.add_argument("-o", "--out", help="output .toml (default: stdout)")
    ap.add_argument("--name", default="cover", help="profile name label")
    ap.add_argument("--mtu", type=int, default=DEFAULT_MTU, help="largest IP packet / max bucket bound (default %(default)s)")
    a = ap.parse_args()

    sizes, times = read_csv(a.csv)
    if not any(sizes.values()):
        print("profile: no usable packets (check --client in extract.py)", file=sys.stderr)
        sys.exit(1)

    out = open(a.out, "w") if a.out else sys.stdout
    try:
        emit(a.name, a.mtu, sizes, times, out)
    finally:
        if a.out:
            out.close()
    if a.out:
        print(f"profile: wrote {a.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
