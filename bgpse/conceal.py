"""Receiver-side concealment of missing tiles (spatial: copy from the row above / below)."""
from __future__ import annotations
import numpy as np


def missing_mask(n: int, B: int, ok: np.ndarray) -> np.ndarray:
    """Per-byte mask (True = missing) from per-tile ok flags."""
    m = np.repeat(~ok.astype(bool), B)[:n]
    return m


def conceal_spatial(flat: np.ndarray, missing: np.ndarray, shape: tuple, prev: np.ndarray | None = None) -> np.ndarray:
    """Fill missing bytes. If a previous frame is given, copy co-located bytes from it (temporal); otherwise copy from
    the row above, then below, then mid-grey."""
    out = flat.copy()
    if prev is not None:
        out[missing] = prev.reshape(-1)[missing]
        return out.reshape(shape)
    rowb = shape[1] * shape[2]
    miss = missing.copy()
    idx = np.nonzero(miss)[0]
    for step in (-rowb, rowb):
        if not idx.size:
            break
        src = idx + step
        valid = (src >= 0) & (src < out.size)
        good = np.zeros(idx.size, bool)
        good[valid] = ~miss[src[valid]]
        out[idx[good]] = out[src[good]]
        miss[idx[good]] = False
        idx = np.nonzero(miss)[0]
    for _ in range(64):  # propagate through multi-row gaps
        if not idx.size:
            break
        src = idx - rowb
        valid = src >= 0
        good = np.zeros(idx.size, bool); good[valid] = ~miss[src[valid]]
        out[idx[good]] = out[src[good]]; miss[idx[good]] = False
        src = idx + rowb
        valid = src < out.size
        good = np.zeros(idx.size, bool); good[valid] = ~miss[src[valid]]
        out[idx[good]] = out[src[good]]; miss[idx[good]] = False
        idx = np.nonzero(miss)[0]
    out[miss] = 128
    return out.reshape(shape)
