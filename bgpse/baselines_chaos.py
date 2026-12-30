"""Comparison baselines from the chaos-based image-encryption literature.

1. ChaosAscon  - re-implementation of variant C1 of
     G. Ozturk, M. E. Cimen, U. Cavusoglu, O. Eldogan, D. Karayel, "Secure and Efficient Data Encryption for Internet of Robotic Things
     via Chaos-Based Ascon", Applied Sciences 15(19):10641, 2025, https://doi.org/10.3390/app151910641  (Algorithm 1).
   Key (16 B) and the 4-byte chaotic part of the nonce come from the Zaslavsky map; nonce = chaotic(4) || counter(4) || session_id(8);
   associated data = device_id || session_id || counter || "ImageEncryption"; unmodified Ascon-AEAD128.
   NOT visible to us in the accessible text of the paper: how an image is split into AEAD messages. We encrypt the whole image as ONE message
   (assumption, stated wherever results are used).
2. ChaosPD     - a generic chaos permutation-diffusion cipher (2D-LSCM keystream; see csrc/chaos.c) in two seedings:
     'hash'  : map seed = SHA-256(K || SHA-256(plaintext)) - the common plaintext-dependent-key construction (the hash must be sent);
     'key'   : map seed = SHA-256(K) only.
   This characterises the architecture class, not one particular paper."""
from __future__ import annotations
import hashlib
import math
import struct

import numpy as np

from . import native

# ----------------------------------------------------------------------------------------- Zaslavsky map (paper, Eq. 6)
E_PARAM, R_PARAM, V_PARAM = 2.718281828459045, 0.9, 0.5
SCALE = 2 ** 35 - 1


def zaslavsky(x0: float, y0: float, steps: int, e: float = E_PARAM, r: float = R_PARAM, v: float = V_PARAM):
    mu = (1 - math.exp(-r)) / r
    x, y = x0, y0; xs, ys = [], []
    for _ in range(steps):
        x_new = (x + v * (1 + mu * y) + e * v * mu * math.cos(2 * math.pi * x)) % 1.0
        y_new = math.exp(-r) * (y + e * math.cos(2 * math.pi * x))
        x, y = x_new, y_new
        xs.append(x); ys.append(y)
    return xs, ys


def _prn(vals):
    return [int(math.floor(v * SCALE)) % 256 for v in vals]


class ChaosAscon:
    """Variant C1. (x0, y0) are the secret initial conditions (paper default 0.1234, 0.5678)."""

    def __init__(self, x0: float = 0.1234, y0: float = 0.5678, device_id: int = 1, session_id: int = 1):
        self.x0, self.y0, self.device, self.session = x0, y0, device_id, session_id
        xs, ys = zaslavsky(x0, y0, 10)
        p1, p2 = _prn(xs), _prn(ys)
        self.key = bytes(p1[0:8] + p2[0:8])
        self.nonce_c = bytes(p1[8:10] + p2[8:10])

    def nonce(self, ctr: int) -> bytes:
        return self.nonce_c + struct.pack("<I", ctr & 0xFFFFFFFF) + struct.pack("<Q", self.session)

    def ad(self, ctr: int) -> bytes:
        return struct.pack("<I", self.device) + struct.pack("<Q", self.session) + struct.pack("<I", ctr & 0xFFFFFFFF) + b"ImageEncryption"

    def encrypt(self, img: np.ndarray, ctr: int):
        ct, tag = native.aead_enc(self.key, self.nonce(ctr), self.ad(ctr), np.ascontiguousarray(img).tobytes())
        return np.frombuffer(ct, np.uint8).copy(), tag

    def decrypt(self, ct: np.ndarray, tag: bytes, ctr: int, shape):
        pt = native.aead_dec(self.key, self.nonce(ctr), self.ad(ctr), ct.tobytes(), tag)
        return None if pt is None else np.frombuffer(pt, np.uint8).reshape(shape).copy()


class ChaosPD:
    def __init__(self, key: bytes, seeding: str = "hash", rounds: int = 2):
        assert seeding in ("hash", "key")
        self.key, self.seeding, self.rounds = key, seeding, rounds

    def _params(self, h: bytes):
        d = hashlib.sha256(self.key + h).digest()
        u = struct.unpack("<QQQ", d[:24])
        x0 = ((u[0] >> 11) + 1) / (2 ** 53 + 2); y0 = ((u[1] >> 11) + 1) / (2 ** 53 + 2)
        mu = 0.5 + 0.5 * ((u[2] >> 11) / 2 ** 53)
        return x0, y0, mu, d[24]

    def encrypt(self, img: np.ndarray):
        flat = np.ascontiguousarray(img).reshape(-1)
        h = hashlib.sha256(flat.tobytes()).digest() if self.seeding == "hash" else b""
        x0, y0, mu, iv = self._params(h)
        return native.chaos_pd(True, flat, x0, y0, mu, self.rounds, iv), h

    def decrypt(self, ct: np.ndarray, h: bytes, shape):
        x0, y0, mu, iv = self._params(h)
        return native.chaos_pd(False, ct, x0, y0, mu, self.rounds, iv).reshape(shape)
