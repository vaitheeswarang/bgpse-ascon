"""Image-security metrics: NPCR/UACI with the Wu-Noonan-Agaian critical values, entropy, chi-square, correlation, PSNR/SSIM."""
from __future__ import annotations
import json
import math
import pathlib

import numpy as np
from scipy import stats as sps
from scipy.ndimage import uniform_filter

F = 255


def npcr_uaci(a: np.ndarray, b: np.ndarray) -> tuple[float, float]:
    """Byte-level NPCR and UACI in percent for two equal-length uint8 arrays."""
    a = a.reshape(-1); b = b.reshape(-1)
    npcr = float((a != b).mean() * 100.0)
    uaci = float(np.abs(a.astype(np.int16) - b.astype(np.int16)).mean() / F * 100.0)
    return npcr, uaci


def npcr_critical(n: int, alpha: float = 0.05) -> float:
    """One-sided lower critical value (percent) for NPCR over n compared bytes (Wu, Noonan, Agaian 2011).
    mean = F/(F+1); std = sqrt(F)/((F+1) sqrt(n)); threshold = mean - z_{1-alpha} std."""
    mean = F / (F + 1); std = math.sqrt(F) / ((F + 1) * math.sqrt(n))
    return 100.0 * (mean - sps.norm.ppf(1 - alpha) * std)


def uaci_interval(n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Two-sided acceptance interval (percent) for UACI over n compared bytes."""
    mu = (F + 2) / (3 * F + 3)
    var = (F + 2) * (F * F + F + 1) / (18 * (F + 1) ** 2 * F * n)
    z = sps.norm.ppf(1 - alpha / 2)
    return 100.0 * (mu - z * math.sqrt(var)), 100.0 * (mu + z * math.sqrt(var))


def passes_npcr_uaci(npcr: float, uaci: float, n: int, alpha: float = 0.05) -> tuple[bool, bool]:
    lo, hi = uaci_interval(n, alpha)
    return npcr >= npcr_critical(n, alpha), lo <= uaci <= hi


def bit_diff_fraction(a: np.ndarray, b: np.ndarray) -> float:
    x = np.bitwise_xor(a.reshape(-1), b.reshape(-1))
    return float(np.unpackbits(x).mean())


def entropy(x: np.ndarray) -> float:
    h = np.bincount(x.reshape(-1), minlength=256).astype(np.float64)
    p = h[h > 0] / h.sum()
    return float(-(p * np.log2(p)).sum())


def local_entropy(x: np.ndarray, k: int = 30, block: int = 1936, rng=None) -> float:
    """Mean Shannon entropy of k non-overlapping blocks of `block` samples (Wu et al. local Shannon entropy)."""
    rng = rng or np.random.default_rng(0)
    flat = x.reshape(-1)
    nb = flat.size // block
    idx = rng.choice(nb, size=min(k, nb), replace=False)
    return float(np.mean([entropy(flat[i * block:(i + 1) * block]) for i in idx]))


_LE_CACHE = pathlib.Path(__file__).with_name("local_entropy_interval.json")


def local_entropy_interval(k: int = 30, block: int = 1936, alpha: float = 0.05, reps: int = 4000, seed: int = 1) -> tuple[float, float]:
    """Acceptance interval for the mean local entropy of ideal random data, by Monte Carlo (cached next to this file)."""
    key = f"{k}_{block}_{alpha}_{reps}"
    cache = json.loads(_LE_CACHE.read_text()) if _LE_CACHE.exists() else {}
    if key in cache:
        return tuple(cache[key])
    rng = np.random.default_rng(seed)
    vals = np.empty(reps)
    for r in range(reps):
        d = rng.integers(0, 256, (k, block), dtype=np.uint8)
        e = np.empty(k)
        for i in range(k):
            h = np.bincount(d[i], minlength=256); p = h[h > 0] / block
            e[i] = -(p * np.log2(p)).sum()
        vals[r] = e.mean()
    lo, hi = np.quantile(vals, [alpha / 2, 1 - alpha / 2])
    cache[key] = [float(lo), float(hi)]
    _LE_CACHE.write_text(json.dumps(cache))
    return float(lo), float(hi)


def chi_square_uniform(x: np.ndarray) -> tuple[float, float]:
    h = np.bincount(x.reshape(-1), minlength=256).astype(np.float64)
    e = h.sum() / 256.0
    chi = float(((h - e) ** 2 / e).sum())
    return chi, float(sps.chi2.sf(chi, 255))


def correlation(img: np.ndarray, direction: str = "h", pairs: int = 10000, rng=None) -> float:
    """Mean adjacent-sample correlation over random pairs (per channel averaged). img: HxW or HxWxC."""
    rng = rng or np.random.default_rng(0)
    a = img if img.ndim == 3 else img[..., None]
    H, W, C = a.shape
    dy, dx = {"h": (0, 1), "v": (1, 0), "d": (1, 1)}[direction]
    ys = rng.integers(0, H - dy, pairs); xs = rng.integers(0, W - dx, pairs)
    out = []
    for c in range(C):
        u = a[ys, xs, c].astype(np.float64); v = a[ys + dy, xs + dx, c].astype(np.float64)
        if u.std() == 0 or v.std() == 0:
            out.append(1.0 if (u == v).all() else 0.0)
        else:
            out.append(float(np.corrcoef(u, v)[0, 1]))
    return float(np.mean(out))


def psnr(a: np.ndarray, b: np.ndarray) -> float:
    mse = float(np.mean((a.astype(np.float64) - b.astype(np.float64)) ** 2))
    return 99.0 if mse == 0 else float(10 * math.log10(255 ** 2 / mse))


def ssim(a: np.ndarray, b: np.ndarray, win: int = 7) -> float:
    """Mean SSIM on the luminance channel (uniform window); adequate for relative comparison."""
    def lum(x):
        x = x.astype(np.float64)
        return x if x.ndim == 2 else 0.299 * x[..., 0] + 0.587 * x[..., 1] + 0.114 * x[..., 2]
    x, y = lum(a), lum(b)
    c1, c2 = (0.01 * 255) ** 2, (0.03 * 255) ** 2
    mx, my = uniform_filter(x, win), uniform_filter(y, win)
    sxx = uniform_filter(x * x, win) - mx * mx; syy = uniform_filter(y * y, win) - my * my; sxy = uniform_filter(x * y, win) - mx * my
    s = ((2 * mx * my + c1) * (2 * sxy + c2)) / ((mx * mx + my * my + c1) * (sxx + syy + c2))
    return float(s.mean())
