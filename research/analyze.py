#!/usr/bin/env python3
"""Compare a tunnel's traffic shape to a reference (the cover service).

Reads CSVs made by extract.py and, for each direction and feature (packet
size and inter-arrival time), measures how far the tunnel's distribution is
from the reference using the Wasserstein (earth-mover) distance and the
two-sample Kolmogorov-Smirnov statistic. Smaller = closer = harder to tell
apart by that feature alone.

Single comparison (Г4 — closeness to the cover):

    python3 analyze.py --reference cover.csv --tunnel marevo.csv

Ablation (Г6 — contribution of each obfuscation module), several tunnel
captures against one reference:

    python3 analyze.py --reference cover.csv \\
        --tunnel plain=none.csv --tunnel pad=padding.csv --tunnel pad+shape=both.csv

Optional --plot DIR writes overlaid CDF plots per feature and direction.
"""
import argparse
import csv
import sys

import numpy as np
from scipy.stats import ks_2samp, wasserstein_distance

FEATURES = ("size", "iat")
DIRS = ("c2s", "s2c")


def load(path, size_col="ip_len"):
    """Return {dir: {"size": np.array, "iat": np.array}}."""
    rows = {d: [] for d in DIRS}
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            d = r.get("dir", "")
            if d in rows:
                rows[d].append((float(r["ts"]), int(r[size_col])))
    out = {}
    for d, rs in rows.items():
        rs.sort()
        ts = np.array([t for t, _ in rs], dtype=float)
        sz = np.array([s for _, s in rs], dtype=float)
        iat = np.diff(ts) * 1e3 if len(ts) > 1 else np.array([])  # milliseconds
        out[d] = {"size": sz, "iat": iat}
    return out


def distances(ref, cur):
    """Wasserstein and KS between two 1-D samples; NaN if either is empty."""
    if len(ref) == 0 or len(cur) == 0:
        return float("nan"), float("nan"), float("nan")
    w = wasserstein_distance(ref, cur)
    ks = ks_2samp(ref, cur)
    return w, ks.statistic, ks.pvalue


def fmt(x):
    return "    —" if x != x else f"{x:8.2f}"  # x!=x is NaN


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reference", required=True, help="cover-service CSV")
    ap.add_argument("--tunnel", action="append", default=[], metavar="[NAME=]CSV",
                    help="tunnel capture; repeat for an ablation table")
    ap.add_argument("--size", default="ip_len", choices=["ip_len", "payload_len", "wire_len"],
                    help="which size column to use (default ip_len)")
    ap.add_argument("--plot", metavar="DIR", help="also write CDF plots to DIR")
    a = ap.parse_args()
    if not a.tunnel:
        ap.error("at least one --tunnel is required")

    ref = load(a.reference, a.size)
    tunnels = []
    for spec in a.tunnel:
        name, _, path = spec.partition("=")
        if not path:
            name, path = path, name  # bare path
        tunnels.append((name or path, load(path, a.size)))

    units = {"size": "bytes", "iat": "ms"}
    print(f"reference: {a.reference}   size column: {a.size}")
    print(f"distance to reference — Wasserstein (W, in the feature's units) "
          f"and Kolmogorov–Smirnov (D, 0..1; p)\n")
    for feat in FEATURES:
        for d in DIRS:
            r = ref[d][feat]
            print(f"[{feat} {d}]  reference n={len(r)}  ({units[feat]})")
            print(f"  {'tunnel':<16} {'n':>7} {'W':>9} {'KS D':>8} {'KS p':>9}")
            for name, t in tunnels:
                w, ksd, ksp = distances(r, t[d][feat])
                print(f"  {name:<16} {len(t[d][feat]):>7} {fmt(w)} {fmt(ksd)} {fmt(ksp)}")
            print()

    if a.plot:
        make_plots(a.plot, ref, tunnels, units)


def make_plots(outdir, ref, tunnels, units):
    import os
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    os.makedirs(outdir, exist_ok=True)

    def cdf(ax, x, label):
        x = np.sort(x)
        if len(x) == 0:
            return
        ax.plot(x, np.arange(1, len(x) + 1) / len(x), label=label, drawstyle="steps-post")

    for feat in FEATURES:
        for d in DIRS:
            fig, ax = plt.subplots(figsize=(6, 4))
            cdf(ax, ref[d][feat], "reference")
            for name, t in tunnels:
                cdf(ax, t[d][feat], name)
            ax.set_title(f"{feat} {d}")
            ax.set_xlabel(units[feat])
            ax.set_ylabel("CDF")
            ax.legend(fontsize=8)
            ax.grid(alpha=0.3)
            p = os.path.join(outdir, f"cdf_{feat}_{d}.png")
            fig.tight_layout()
            fig.savefig(p, dpi=110)
            plt.close(fig)
    print(f"plots written to {outdir}/", file=sys.stderr)


if __name__ == "__main__":
    main()
