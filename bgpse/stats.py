"""Statistics for benchmarking: summaries, bootstrap CI, paired Wilcoxon, Holm correction, Hodges-Lehmann shift."""
from __future__ import annotations
import numpy as np
from scipy import stats as sps


def summarize(x, boot: int = 10000, seed: int = 0) -> dict:
    x = np.asarray(x, dtype=np.float64)
    rng = np.random.default_rng(seed)
    med = float(np.median(x))
    if x.size > 1:
        idx = rng.integers(0, x.size, (boot, x.size))
        meds = np.median(x[idx], axis=1)
        lo, hi = np.quantile(meds, [0.025, 0.975])
    else:
        lo = hi = med
    q1, q3 = np.quantile(x, [0.25, 0.75])
    return dict(n=int(x.size), median=med, q1=float(q1), q3=float(q3), iqr=float(q3 - q1), mean=float(x.mean()),
                std=float(x.std(ddof=1)) if x.size > 1 else 0.0, min=float(x.min()), max=float(x.max()), ci_lo=float(lo), ci_hi=float(hi))


def holm(pvals) -> np.ndarray:
    p = np.asarray(pvals, dtype=np.float64); m = p.size
    order = np.argsort(p); adj = np.empty(m); run = 0.0
    for rank, i in enumerate(order):
        run = max(run, (m - rank) * p[i]); adj[i] = min(1.0, run)
    return adj


def hodges_lehmann(diffs) -> float:
    d = np.asarray(diffs, dtype=np.float64)
    i, j = np.triu_indices(d.size)
    return float(np.median((d[i] + d[j]) / 2.0))


def paired_wilcoxon(a, b) -> dict:
    a, b = np.asarray(a, float), np.asarray(b, float)
    d = a - b
    if np.allclose(d, 0):
        return dict(statistic=0.0, p=1.0, hl_shift=0.0)
    r = sps.wilcoxon(a, b)
    return dict(statistic=float(r.statistic), p=float(r.pvalue), hl_shift=hodges_lehmann(d))
