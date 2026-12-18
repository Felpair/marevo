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

Beyond the marginals. Padding and the shaper fit sizes and gaps one at a
time, so the marginal tables can look close while the traffic is still easy
to tell apart. Three more views, printed after the marginal tables:

  joint     size x preceding gap, per direction: Jensen-Shannon divergence
            between the 2-D histograms (bits, 0..1; bins at reference
            quantiles) and the mutual information I(size; gap) of each
            capture. Real traffic couples them (big packets come in bursts
            with tiny gaps); independent shaping does not.
  bursts    packets closer than --burst-gap ms form a burst, per direction:
            burst length (packets) and burst bytes; and on the merged flow,
            the length of runs of packets in one direction. W and KS as above.
  detector  classifier two-sample test (C2ST): the flow is cut into windows
            of --window packets, each window becomes a feature vector, and a
            gradient-boosted classifier is cross-validated on telling tunnel
            windows from reference windows. ROC-AUC 0.5 = it cannot, 1.0 =
            it always can. This is the closest thing here to a real DPI
            classifier (and the Г5 baseline). Needs scikit-learn; skipped
            with a note without it, or with --no-detector.

research/selftest.py checks that these views catch what the marginals miss.
"""
import argparse
import csv
import sys

import numpy as np
from scipy.stats import ks_2samp, wasserstein_distance

FEATURES = ("size", "iat")
DIRS = ("c2s", "s2c")


def load(path, size_col="ip_len"):
    """Read an extract.py CSV; see from_packets for the result."""
    pkts = []
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            d = r.get("dir", "")
            if d in DIRS:
                pkts.append((float(r["ts"]), DIRS.index(d), int(r[size_col])))
    return from_packets(pkts)


def from_packets(pkts):
    """Build the feature dict from (ts_seconds, dir_index, size) tuples.

    Returns {dir: {"ts", "size", "iat"}} per direction (iat in ms, one
    shorter than size) plus "flow": {"ts", "dir", "size"} for the merged,
    time-ordered flow.
    """
    pkts = sorted(pkts)
    out = {}
    for i, d in enumerate(DIRS):
        ts = np.array([t for t, k, _ in pkts if k == i], dtype=float)
        sz = np.array([s for _, k, s in pkts if k == i], dtype=float)
        iat = np.diff(ts) * 1e3 if len(ts) > 1 else np.array([])  # milliseconds
        out[d] = {"ts": ts, "size": sz, "iat": iat}
    out["flow"] = {
        "ts": np.array([t for t, _, _ in pkts], dtype=float),
        "dir": np.array([k for _, k, _ in pkts], dtype=int),
        "size": np.array([s for _, _, s in pkts], dtype=float),
    }
    return out


# --- joint size x gap -------------------------------------------------------

JOINT_BINS = 8


def _edges(x, bins):
    """Bin edges at quantiles of x, deduplicated, open at both ends."""
    q = np.unique(np.quantile(x, np.linspace(0, 1, bins + 1)[1:-1]))
    return np.concatenate(([-np.inf], q, [np.inf]))


def joint_hist(size, gap, se, ge):
    """Normalised 2-D histogram of (size, preceding gap) on given edges."""
    h, _, _ = np.histogram2d(size, gap, bins=[se, ge])
    return h / max(h.sum(), 1)


def js_divergence(p, q, eps=1e-9):
    """Jensen-Shannon divergence in bits (0..1) between two histograms."""
    p = p.ravel() + eps
    q = q.ravel() + eps
    p, q = p / p.sum(), q / q.sum()
    m = (p + q) / 2
    return float(0.5 * np.sum(p * np.log2(p / m)) + 0.5 * np.sum(q * np.log2(q / m)))


def mutual_info(h):
    """Mutual information (bits) of a normalised 2-D histogram."""
    px = h.sum(axis=1, keepdims=True)
    py = h.sum(axis=0, keepdims=True)
    nz = h > 0
    return float(np.sum(h[nz] * np.log2(h[nz] / (px @ py)[nz])))


def joint_pairs(dd):
    """(size, preceding gap) pairs of one direction; gap in ms."""
    return dd["size"][1:], dd["iat"]


def joint_compare(ref_d, cur_d, bins=JOINT_BINS):
    """JS(ref, cur) on reference-quantile bins, MI(ref), MI(cur)."""
    rs, rg = joint_pairs(ref_d)
    cs, cg = joint_pairs(cur_d)
    if len(rs) < 2 * bins or len(cs) < 2 * bins:
        return float("nan"), float("nan"), float("nan")
    se, ge = _edges(rs, bins), _edges(rg, bins)
    hr, hc = joint_hist(rs, rg, se, ge), joint_hist(cs, cg, se, ge)
    return js_divergence(hr, hc), mutual_info(hr), mutual_info(hc)


# --- bursts and direction runs ---------------------------------------------

def bursts(dd, gap_ms):
    """Per direction: lengths (packets) and byte totals of bursts, a burst
    being a maximal run of packets each within gap_ms of the previous."""
    sz = dd["size"]
    if len(sz) == 0:
        return np.array([]), np.array([])
    breaks = np.flatnonzero(dd["iat"] >= gap_ms) + 1
    starts = np.concatenate(([0], breaks))
    ends = np.concatenate((breaks, [len(sz)]))
    lens = (ends - starts).astype(float)
    byts = np.add.reduceat(sz, starts)
    return lens, byts


def runs(flow):
    """Lengths of runs of consecutive packets in one direction (merged flow)."""
    d = flow["dir"]
    if len(d) == 0:
        return np.array([])
    change = np.flatnonzero(np.diff(d) != 0) + 1
    edges = np.concatenate(([0], change, [len(d)]))
    return np.diff(edges).astype(float)


# --- classifier two-sample test --------------------------------------------

def window_features(cap, window, gap_ms):
    """One feature vector per non-overlapping window of `window` packets of
    the merged flow: per direction share, size and log-gap statistics, burst
    count and mean run length. No absolute times, no packet contents."""
    f = cap["flow"]
    n = len(f["ts"]) // window
    rows = []
    for w in range(n):
        sl = slice(w * window, (w + 1) * window)
        ts, dr, sz = f["ts"][sl], f["dir"][sl], f["size"][sl]
        row = []
        for k in range(len(DIRS)):
            m = dr == k
            s = sz[m]
            g = np.diff(ts[m]) * 1e3
            lg = np.log10(g + 1e-3) if len(g) else np.array([0.0])
            row += [m.mean()]
            row += list(np.percentile(s, [10, 50, 90])) + [s.mean(), s.std()] if len(s) else [0.0] * 5
            row += list(np.percentile(lg, [10, 50, 90])) + [lg.mean(), lg.std()]
            row += [float(np.sum(g >= gap_ms) + (1 if len(s) else 0))]  # bursts
        lg_all = np.log10(np.diff(ts) * 1e3 + 1e-3)
        row += list(np.percentile(lg_all, [10, 50, 90]))
        row += [runs({"dir": dr}).mean()]
        rows.append(row)
    return np.array(rows, dtype=float)


def c2st_auc(ref, cur, window, gap_ms, seed=0, folds=5):
    """Cross-validated ROC-AUC of a classifier telling cur windows from ref
    windows; classes balanced by subsampling. Returns (auc, n_windows) or
    (nan, n) when there are fewer than 20 windows per side."""
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.metrics import roc_auc_score
    from sklearn.model_selection import StratifiedKFold, cross_val_predict

    xr = window_features(ref, window, gap_ms)
    xc = window_features(cur, window, gap_ms)
    n = min(len(xr), len(xc))
    if n < 20:
        return float("nan"), n
    rng = np.random.default_rng(seed)
    xr = xr[rng.choice(len(xr), n, replace=False)]
    xc = xc[rng.choice(len(xc), n, replace=False)]
    x = np.vstack((xr, xc))
    y = np.concatenate((np.zeros(n), np.ones(n)))
    clf = HistGradientBoostingClassifier(max_iter=200, random_state=seed)
    cv = StratifiedKFold(n_splits=min(folds, n), shuffle=True, random_state=seed)
    p = cross_val_predict(clf, x, y, cv=cv, method="predict_proba")[:, 1]
    return float(roc_auc_score(y, p)), n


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
    ap.add_argument("--burst-gap", type=float, default=1.0, metavar="MS",
                    help="packets closer than this (ms) form one burst (default 1.0)")
    ap.add_argument("--window", type=int, default=32, metavar="N",
                    help="packets per detector window (default 32)")
    ap.add_argument("--no-detector", action="store_true", help="skip the classifier test")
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

    report_beyond(ref, tunnels, a.burst_gap, a.window, not a.no_detector)

    if a.plot:
        make_plots(a.plot, ref, tunnels, units)


def report_beyond(ref, tunnels, gap_ms, window, detector=True, out=sys.stdout):
    """Print the joint, burst and detector tables (see the module doc)."""
    w = out.write
    w("--- beyond the marginals ---\n\n")
    for d in DIRS:
        _, mi_r, _ = joint_compare(ref[d], ref[d])
        w(f"[joint size×gap {d}]  reference I(size;gap)={fmt(mi_r).strip()} bits\n")
        w(f"  {'tunnel':<16} {'JS':>8} {'I(size;gap)':>12}\n")
        for name, t in tunnels:
            js, _, mi_c = joint_compare(ref[d], t[d])
            w(f"  {name:<16} {fmt(js)} {fmt(mi_c):>12}\n")
        w("\n")
    for d in DIRS:
        rl, rb = bursts(ref[d], gap_ms)
        w(f"[bursts {d}]  gap < {gap_ms} ms; reference n={len(rl)} bursts, "
          f"mean {fmt(rl.mean() if len(rl) else float('nan')).strip()} pkts\n")
        w(f"  {'tunnel':<16} {'n':>7} {'W pkts':>9} {'KS D':>8} {'W bytes':>10} {'KS D':>8}\n")
        for name, t in tunnels:
            cl, cb = bursts(t[d], gap_ms)
            wl, dl, _ = distances(rl, cl)
            wb, db, _ = distances(rb, cb)
            w(f"  {name:<16} {len(cl):>7} {fmt(wl)} {fmt(dl)} {fmt(wb):>10} {fmt(db)}\n")
        w("\n")
    rr = runs(ref["flow"])
    w(f"[direction runs]  reference n={len(rr)}\n")
    w(f"  {'tunnel':<16} {'n':>7} {'W':>9} {'KS D':>8}\n")
    for name, t in tunnels:
        cr = runs(t["flow"])
        wr, dr_, _ = distances(rr, cr)
        w(f"  {name:<16} {len(cr):>7} {fmt(wr)} {fmt(dr_)}\n")
    w("\n")
    if not detector:
        return
    try:
        import sklearn  # noqa: F401
    except ImportError:
        w("[detector] skipped: scikit-learn is not installed (pip install scikit-learn)\n")
        return
    w(f"[detector]  C2ST, windows of {window} packets, gradient boosting, 5-fold CV\n")
    w(f"  {'tunnel':<16} {'windows':>8} {'ROC-AUC':>8}\n")
    for name, t in tunnels:
        auc, n = c2st_auc(ref, t, window, gap_ms)
        note = "" if auc == auc else "  (fewer than 20 windows per side)"
        w(f"  {name:<16} {n:>8} {fmt(auc)}{note}\n")
    w("  0.5 = the classifier cannot tell them apart; 1.0 = it always can\n\n")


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
