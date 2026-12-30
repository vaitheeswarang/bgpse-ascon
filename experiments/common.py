"""Shared helpers for the experiment scripts."""
from __future__ import annotations
import csv
import json
import os
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bgpse import native                      # noqa: E402
from bgpse.images import load_corpus           # noqa: E402
from bgpse.scheme import Codec                 # noqa: E402
from bgpse.v2core import V2Core                # noqa: E402

TILE = 16384


def load_cfg(name_or_path: str) -> dict:
    p = Path(name_or_path)
    if not p.exists():
        p = ROOT / "configs" / f"{name_or_path}.json"
    return json.loads(p.read_text())


def write_csv(path: Path, rows: list[dict]) -> None:
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("")
        return
    keys = list(dict.fromkeys(k for r in rows for k in r))
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys); w.writeheader(); w.writerows(rows)


def corpus(cfg: dict, data_root):
    """(dataset, name, size, image) tuples. Uses the prepared datasets when present, else the labelled synthetic set."""
    return list(load_corpus(data_root, tuple(cfg["sizes"]), cfg.get("limit_per_dataset")))


def rng_for(cfg: dict, tag: str) -> np.random.Generator:
    return np.random.default_rng([cfg["seed"], sum(map(ord, tag))])


def det_key(cfg: dict, tag: str, n: int = 32) -> bytes:
    return rng_for(cfg, tag).bytes(n)


# ----------------------------------------------------------------------------------------------- scheme adapters
def make_scheme(name: str, key: bytes, n: int, nthreads: int = 1):
    """Return fn(img, ctr) -> ciphertext bytes (uint8 array of length n, tag excluded) for sensitivity-type experiments.
    All adapters are deterministic given (key, img, ctr)."""
    if name in ("S", "N", "F"):
        c = Codec(key, profile=name, B=TILE, nthreads=nthreads)
        return lambda img, ctr: c.encrypt(img, ctr).ct
    if name == "Ascon-fixed-nonce":
        k = np.frombuffer(key[:16], np.uint8).copy(); nn = np.frombuffer(bytes(16), np.uint8).copy()
        return lambda img, ctr: native.aead_enc_np(k, nn, np.ascontiguousarray(img).reshape(-1))[0]
    if name == "AES-256-GCM-fixed-nonce":
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        a = AESGCM(key[:32])
        return lambda img, ctr: np.frombuffer(a.encrypt(bytes(12), np.ascontiguousarray(img).tobytes(), b"")[:n], np.uint8)
    if name in ("v2-2r", "v2-1r"):
        core = V2Core(key[:32], n, TILE, 2 if name == "v2-2r" else 1, nthreads)
        return lambda img, ctr: core.encrypt(np.ascontiguousarray(img).reshape(-1))
    raise ValueError(name)


def one_byte_change(img: np.ndarray, rng: np.random.Generator) -> np.ndarray:
    """Add 1 (mod 256) to one randomly chosen byte (one channel of one pixel)."""
    out = img.copy(); flat = out.reshape(-1)
    i = int(rng.integers(0, flat.size)); flat[i] = np.uint8((int(flat[i]) + 1) % 256)
    return out


def flip_bit(b: bytes, i: int) -> bytes:
    a = bytearray(b); a[i // 8] ^= 1 << (i % 8); return bytes(a)
