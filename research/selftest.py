#!/usr/bin/env python3
"""Self-test for analyze.py: do the joint, burst and detector views catch
what the marginal tables miss?

Three synthetic flows, no captures needed:

  reference  a bursty "cover service": in each direction, bursts of large
             packets with sub-millisecond gaps, separated by small packets
             after long pauses — so size and gap are coupled.
  control    a second, independent run of the same generator. Everything
             should be near zero and the detector near AUC 0.5.
  shuffled   what independent shaping produces at best: every size and
             every gap drawn from the reference's own marginals, but
             independently of each other (pad + shaper fit sizes and gaps
             one at a time). Marginals match by construction; the coupling
             is gone.

Run:  python3 research/selftest.py      (exit status 1 if a check fails)

Typical result (60 s per flow): marginal KS D below 0.01 for "shuffled",
yet I(size;gap) drops from 0.17-0.45 bits to ~0, joint JS is 20-60x the
control's, and the detector reaches ROC-AUC ~0.85 (control ~0.5). Burst
lengths are the weakest of the three signals in this model. The thresholds
below were set after the first run, as a regression guard, not as a test
of a prediction.
"""
import io
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analyze  # noqa: E402

DIRS = analyze.DIRS


def bursty(seed, seconds=60.0):
    """(ts, dir, size) for the bursty cover model, both directions."""
    rng = np.random.default_rng(seed)
    pkts = []
    for k, (big, mean_burst, pause_ms) in enumerate([(1400, 12, 25.0), (1200, 6, 40.0)]):
        t = 0.0
        while t < seconds:
            n = rng.geometric(1 / mean_burst)
            for _ in range(n):
                t += rng.exponential(0.08e-3)  # ~0.08 ms inside a burst
                pkts.append((t, k, big + int(rng.integers(-40, 40))))
            t += rng.exponential(pause_ms * 1e-3)  # pause, then a small packet
            pkts.append((t, k, int(rng.integers(52, 120))))
    return pkts


def shuffled(ref_cap, seed):
    """Same per-direction size and gap marginals as ref_cap, drawn
    independently of each other."""
    rng = np.random.default_rng(seed)
    pkts = []
    for k, d in enumerate(DIRS):
        sz, iat = ref_cap[d]["size"], ref_cap[d]["iat"] / 1e3
        sizes = rng.choice(sz, len(sz))
        gaps = rng.choice(iat, len(sz))
        ts = np.cumsum(gaps)
        pkts += [(float(t), k, int(s)) for t, s in zip(ts, sizes)]
    return pkts


def main():
    ref = analyze.from_packets(bursty(1))
    control = analyze.from_packets(bursty(2))
    shuf = analyze.from_packets(shuffled(ref, 3))
    tunnels = [("control", control), ("shuffled", shuf)]

    buf = io.StringIO()
    analyze.report_beyond(ref, tunnels, gap_ms=1.0, window=32, out=buf)
    print(buf.getvalue())

    fails = []

    def check(cond, msg):
        print(("  ok   " if cond else "  FAIL ") + msg)
        if not cond:
            fails.append(msg)

    print("checks:")
    for d in DIRS:
        for feat in ("size", "iat"):
            _, ks_c, _ = analyze.distances(ref[d][feat], control[d][feat])
            _, ks_s, _ = analyze.distances(ref[d][feat], shuf[d][feat])
            check(ks_s < 0.05, f"marginal {feat} {d}: shuffled matches (KS D={ks_s:.3f})")
        js_c, mi_r, _ = analyze.joint_compare(ref[d], control[d])
        js_s, _, mi_s = analyze.joint_compare(ref[d], shuf[d])
        check(js_c < 0.02, f"joint {d}: control close (JS={js_c:.3f})")
        check(js_s > 10 * max(js_c, 0.002), f"joint {d}: shuffled far (JS={js_s:.3f} vs control {js_c:.3f})")
        check(mi_s < mi_r / 3, f"joint {d}: coupling lost (I={mi_s:.3f} vs reference {mi_r:.3f} bits)")
        bl_r, _ = analyze.bursts(ref[d], 1.0)
        bl_c, _ = analyze.bursts(control[d], 1.0)
        bl_s, _ = analyze.bursts(shuf[d], 1.0)
        _, dc, pc = analyze.distances(bl_r, bl_c)
        _, ds, ps = analyze.distances(bl_r, bl_s)
        check(ps < 1e-3 and pc > 1e-2,
              f"bursts {d}: shuffled differs significantly (KS D={ds:.3f} p={ps:.1e}; control D={dc:.3f} p={pc:.2f})")
    try:
        import sklearn  # noqa: F401
    except ImportError:
        print("  skip detector checks: scikit-learn not installed")
    else:
        auc_c, _ = analyze.c2st_auc(ref, control, 32, 1.0)
        auc_s, _ = analyze.c2st_auc(ref, shuf, 32, 1.0)
        check(auc_c < 0.6, f"detector: control indistinguishable (AUC={auc_c:.3f})")
        check(auc_s > 0.75, f"detector: shuffled detected (AUC={auc_s:.3f})")

    print(f"\n{len(fails)} failed" if fails else "\nall checks passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
