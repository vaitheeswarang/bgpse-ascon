"""Baselines timed on the same machine with the same frame: AES-GCM, AES-GCM-SIV, ChaCha20-Poly1305 (OpenSSL through the
`cryptography` package), plain Ascon-AEAD128 over the whole frame, and tiled variants for a fair multi-thread comparison,
plus the governance-matched pipelines (ECDH + HKDF + AEAD + ECDSA)."""
from __future__ import annotations
import os
from concurrent.futures import ThreadPoolExecutor

import numpy as np
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import native

AEADS = {"AES-256-GCM": (AESGCM, 32), "AES-128-GCM": (AESGCM, 16), "AES-256-GCM-SIV": (AESGCMSIV, 32), "ChaCha20-Poly1305": (ChaCha20Poly1305, 32)}


def whole_frame(name: str):
    cls, klen = AEADS[name]
    a = cls(os.urandom(klen))
    ctr = [0]

    def run(frame: np.ndarray):
        ctr[0] += 1
        return a.encrypt(ctr[0].to_bytes(12, "little"), frame.tobytes(), b"hdr")
    return run


def plain_ascon(frame_bytes: int | None = None):
    key = np.frombuffer(os.urandom(16), np.uint8).copy()
    nonce = np.frombuffer(os.urandom(16), np.uint8).copy()

    def run(frame: np.ndarray):
        nonce[0] += 1
        return native.aead_enc_np(key, nonce, np.ascontiguousarray(frame).reshape(-1))
    return run


def tiled(name: str, B: int, nthreads: int):
    """Independent AEAD per tile, nonce = (frame, tile) counter, tiles spread over a thread pool (OpenSSL releases the GIL)."""
    cls, klen = AEADS[name]
    a = cls(os.urandom(klen))
    pool = ThreadPoolExecutor(max_workers=nthreads) if nthreads > 1 else None
    ctr = [0]

    def run(frame: np.ndarray):
        ctr[0] += 1
        flat = frame.reshape(-1); n = flat.size; m = -(-n // B); base = ctr[0] << 24
        mv = memoryview(flat)
        def one(t):
            return a.encrypt((base + t).to_bytes(12, "little"), bytes(mv[t * B:(t + 1) * B]), b"")
        return list(pool.map(one, range(m))) if pool else [one(t) for t in range(m)]
    return run


def governance_per_frame(name: str = "AES-256-GCM"):
    """v1-style: ephemeral ECDH + HKDF + AEAD + ECDSA signature over the tag, for every frame."""
    cls, klen = AEADS[name]
    rx = ec.generate_private_key(ec.SECP256R1()); sk = ec.generate_private_key(ec.SECP256R1())
    rxpub = rx.public_key()

    def run(frame: np.ndarray):
        eph = ec.generate_private_key(ec.SECP256R1())
        shared = eph.exchange(ec.ECDH(), rxpub)
        key = HKDF(algorithm=hashes.SHA256(), length=klen, salt=None, info=b"gov").derive(shared)
        ct = cls(key).encrypt(os.urandom(12), frame.tobytes(), b"hdr")
        return ct, sk.sign(ct[-16:], ec.ECDSA(hashes.SHA256()))
    return run


def governance_session(name: str = "AES-256-GCM", checkpoint_every: int = 16):
    """Session-amortised: key fixed per session, AEAD per frame, one ECDSA signature per checkpoint."""
    cls, klen = AEADS[name]
    a = cls(os.urandom(klen)); sk = ec.generate_private_key(ec.SECP256R1()); ctr = [0]

    def run(frame: np.ndarray):
        ctr[0] += 1
        ct = a.encrypt(ctr[0].to_bytes(12, "little"), frame.tobytes(), b"hdr")
        sig = sk.sign(ct[-16:], ec.ECDSA(hashes.SHA256())) if ctr[0] % checkpoint_every == 0 else b""
        return ct, sig
    return run
