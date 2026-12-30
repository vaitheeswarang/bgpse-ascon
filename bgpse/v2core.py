"""v2 custom core (forward/backward S-box chains + stride permutation) for the E10 ablation only.
S-boxes come from the GL(8,2) affine-equivalence family S(x) = A_out inv(A_in x ^ b_in) ^ b_out."""
from __future__ import annotations
import math

import numpy as np
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import native


def _gf_inv_table() -> np.ndarray:
    def mul(a, b):
        r = 0
        for _ in range(8):
            if b & 1:
                r ^= a
            h = a & 0x80; a = (a << 1) & 0xFF
            if h:
                a ^= 0x1B
            b >>= 1
        return r
    t = np.zeros(256, np.uint8)
    for a in range(1, 256):
        x = 1
        for _ in range(254):
            x = mul(x, a)
        t[a] = x
    return t


INV = _gf_inv_table()


def _rank_ok(cols) -> bool:
    basis = []
    for v in cols:
        for b in basis:
            v = min(v, v ^ b)
        if v:
            basis.append(v)
    return len(basis) == 8


def _apply(cols, x):
    out = np.zeros_like(x)
    for i, c in enumerate(cols):
        out ^= np.where((x >> i) & 1, c, 0).astype(np.uint8)
    return out


class _Stream:
    def __init__(self, key: bytes):
        self.enc = Cipher(algorithms.AES(key), modes.CTR(b"\x00" * 16)).encryptor()

    def read(self, n: int) -> bytes:
        return self.enc.update(b"\x00" * n)


def make_sbox(stream: _Stream):
    def matrix():
        while True:
            cols = [int(v) for v in stream.read(8)]
            if _rank_ok(cols):
                return cols
    ai, ao = matrix(), matrix(); bi, bo = stream.read(1)[0], stream.read(1)[0]
    x = np.arange(256, dtype=np.uint8)
    S = (_apply(ao, INV[_apply(ai, x) ^ bi]) ^ bo).astype(np.uint8)
    I = np.empty(256, np.uint8); I[S] = x
    return S, I


class V2Core:
    """Two-round (default) tile-local chain cipher over a buffer of n = m*B bytes."""

    def __init__(self, key32: bytes, n: int, B: int = 16384, rounds: int = 2, nthreads: int = 1):
        assert n % B == 0
        self.n, self.B, self.rounds, self.nt = n, B, rounds, nthreads
        okm = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"v2core").derive(key32)
        st = _Stream(okm)
        sb = [make_sbox(st) for _ in range(2 * rounds)]
        self.S1 = np.concatenate([sb[2 * r][0] for r in range(rounds)]); self.I1 = np.concatenate([sb[2 * r][1] for r in range(rounds)])
        self.S2 = np.concatenate([sb[2 * r + 1][0] for r in range(rounds)]); self.I2 = np.concatenate([sb[2 * r + 1][1] for r in range(rounds)])
        self.R = np.frombuffer(st.read(rounds * n), np.uint8).copy()
        m = n // B
        self.IV = np.frombuffer(st.read(rounds * m * 2), np.uint8).copy()
        s = int(self.n * 0.6180339887)
        s += int.from_bytes(st.read(2), "little") % 1024
        while math.gcd(s, n) != 1:
            s += 1
        self.s = s

    def encrypt(self, x: np.ndarray) -> np.ndarray:
        return native.v2_encrypt(x, self.B, self.rounds, self.S1, self.S2, self.R, self.IV, self.s, self.nt)

    def decrypt(self, x: np.ndarray) -> np.ndarray:
        return native.v2_decrypt(x, self.B, self.rounds, self.I1, self.I2, self.R, self.IV, self.s, self.nt)
