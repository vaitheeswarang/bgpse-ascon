"""ctypes bindings for the native library (builds it with `make` on first use)."""
from __future__ import annotations
import ctypes as C
import os
import pathlib
import subprocess

import numpy as np

ROOT = pathlib.Path(__file__).resolve().parents[1]
LIB_PATH = ROOT / "build" / "libbgpse.so"
_SRC = [ROOT / "csrc" / n for n in ("ascon_tile.c", "ascon_scalar.h", "v2core.c", "chaos.c")]


def _needs_build() -> bool:
    if not LIB_PATH.exists():
        return True
    t = LIB_PATH.stat().st_mtime
    return any(s.stat().st_mtime > t for s in _SRC)


def build(force: bool = False) -> None:
    if force or _needs_build():
        r = subprocess.run(["make", "-C", str(ROOT)], capture_output=True, text=True)
        if r.returncode != 0:   # a foreign `as` earlier on PATH (e.g. a cross-compiler toolchain) breaks the default build: use the system assembler
            r = subprocess.run(["make", "-C", str(ROOT), "CC=cc -B/usr/bin"], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError("native build failed (is build-essential installed?):\n" + r.stdout + r.stderr)


build()
_lib = C.CDLL(str(LIB_PATH))
P = C.c_void_p
_lib.bgpse_hash256.argtypes = [P, C.c_size_t, P]
_lib.bgpse_aead128_enc.argtypes = [P, P, P, C.c_size_t, P, C.c_size_t, P, P, C.c_int, C.c_int]
_lib.bgpse_aead128_dec.argtypes = [P, P, P, C.c_size_t, P, C.c_size_t, P, P, C.c_int, C.c_int]
_lib.bgpse_aead128_dec.restype = C.c_int
_lib.bgpse_siv.argtypes = [C.c_int, P, C.c_uint64, P, C.c_size_t, P, C.c_size_t, C.c_size_t, P, C.c_int]
_lib.bgpse_siv.restype = C.c_int
_lib.bgpse_enc_tiles.argtypes = [P, P, C.c_uint64, P, P, C.c_size_t, C.c_size_t, P, P, C.c_int, C.c_int, C.c_int]
_lib.bgpse_enc_tiles.restype = C.c_int
_lib.bgpse_dec_tiles.argtypes = [P, P, C.c_uint64, P, P, P, C.c_size_t, C.c_size_t, P, P, C.c_int, C.c_int, C.c_int]
_lib.bgpse_dec_tiles.restype = C.c_int
_lib.bgpse_dec_one_tile.argtypes = [P, P, C.c_uint64, P, C.c_uint32, P, C.c_size_t, P, P, C.c_int, C.c_int]
_lib.bgpse_dec_one_tile.restype = C.c_int
_lib.bgpse_max_threads.restype = C.c_int
_lib.chaos_pd.argtypes = [C.c_int, P, C.c_size_t, C.c_double, C.c_double, C.c_double, C.c_int, C.c_uint8]
_lib.chaos_pd.restype = C.c_int
_lib.v2_encrypt.argtypes = [P, C.c_long, C.c_long, C.c_int, P, P, P, P, C.c_uint64, C.c_int]
_lib.v2_decrypt.argtypes = [P, C.c_long, C.c_long, C.c_int, P, P, P, P, C.c_uint64, C.c_int]


def _p(a) -> int:
    return a.ctypes.data


def u8(b) -> np.ndarray:
    """bytes / bytearray / ndarray -> contiguous uint8 array (no copy for ndarray uint8)."""
    if isinstance(b, np.ndarray):
        return np.ascontiguousarray(b, dtype=np.uint8).reshape(-1)
    return np.frombuffer(bytes(b), dtype=np.uint8).copy()


def max_threads() -> int:
    return int(_lib.bgpse_max_threads())


def lanes() -> int:
    return int(_lib.bgpse_lanes())


def hash256(msg: bytes) -> bytes:
    m = u8(msg) if len(msg) else np.zeros(1, np.uint8)
    out = np.zeros(32, np.uint8)
    _lib.bgpse_hash256(_p(m), len(msg), _p(out))
    return out.tobytes()


def aead_enc(key: bytes, nonce: bytes, ad: bytes, pt: bytes, ra: int = 12, rb: int = 8):
    k, nn = u8(key), u8(nonce)
    a = u8(ad) if len(ad) else np.zeros(1, np.uint8)
    p = u8(pt) if len(pt) else np.zeros(1, np.uint8)
    ct = np.zeros(max(len(pt), 1), np.uint8)
    tag = np.zeros(16, np.uint8)
    _lib.bgpse_aead128_enc(_p(k), _p(nn), _p(a), len(ad), _p(p), len(pt), _p(ct), _p(tag), ra, rb)
    return ct[: len(pt)].tobytes(), tag.tobytes()


def aead_dec(key: bytes, nonce: bytes, ad: bytes, ct: bytes, tag: bytes, ra: int = 12, rb: int = 8):
    k, nn, t = u8(key), u8(nonce), u8(tag)
    a = u8(ad) if len(ad) else np.zeros(1, np.uint8)
    c = u8(ct) if len(ct) else np.zeros(1, np.uint8)
    pt = np.zeros(max(len(ct), 1), np.uint8)
    r = _lib.bgpse_aead128_dec(_p(k), _p(nn), _p(a), len(ad), _p(c), len(ct), _p(t), _p(pt), ra, rb)
    return (pt[: len(ct)].tobytes() if r else None)


def aead_enc_np(key: np.ndarray, nonce: np.ndarray, pt: np.ndarray, ra: int = 12, rb: int = 8):
    """Whole-buffer Ascon-AEAD128 with no AD on numpy arrays (plain Ascon baseline, no copies)."""
    ct = np.empty_like(pt)
    tag = np.zeros(16, np.uint8)
    dummy = np.zeros(1, np.uint8)
    _lib.bgpse_aead128_enc(_p(key), _p(nonce), _p(dummy), 0, _p(pt), pt.size, _p(ct), _p(tag), ra, rb)
    return ct, tag


def siv(profile: int, km: bytes, ctr: int, hdr: bytes, frame: np.ndarray, B: int, nthreads: int = 0) -> bytes:
    sigma = np.zeros(16, np.uint8)
    k, h = u8(km), u8(hdr)
    f = np.ascontiguousarray(frame).reshape(-1)
    r = _lib.bgpse_siv(profile, _p(k), ctr, _p(h), len(hdr), _p(f), f.size, B, _p(sigma), nthreads)
    if r != 0:
        raise ValueError(f"bgpse_siv failed ({r}); header length must be a multiple of 8 and B a multiple of 16")
    return sigma.tobytes()


def enc_tiles(kf: bytes, sigma: bytes, ctr: int, hh: bytes, frame: np.ndarray, B: int, nthreads: int = 0, ra: int = 12, rb: int = 8):
    f = np.ascontiguousarray(frame).reshape(-1)
    n = f.size
    m = -(-n // B)
    ct = np.empty(n, np.uint8)
    tags = np.empty(m * 16, np.uint8)
    k, s, h = u8(kf), u8(sigma), u8(hh)
    r = _lib.bgpse_enc_tiles(_p(k), _p(s), ctr, _p(h), _p(f), n, B, _p(ct), _p(tags), nthreads, ra, rb)
    if r != 0:
        raise ValueError("bgpse_enc_tiles failed")
    return ct, tags


def dec_tiles(kf: bytes, sigma: bytes, ctr: int, hh: bytes, ct: np.ndarray, tags: np.ndarray, B: int, nthreads: int = 0, ra: int = 12, rb: int = 8):
    n = ct.size
    m = -(-n // B)
    out = np.empty(n, np.uint8)
    ok = np.zeros(m, np.uint8)
    k, s, h = u8(kf), u8(sigma), u8(hh)
    c = np.ascontiguousarray(ct)
    tg = np.ascontiguousarray(tags)
    r = _lib.bgpse_dec_tiles(_p(k), _p(s), ctr, _p(h), _p(c), _p(tg), n, B, _p(out), _p(ok), nthreads, ra, rb)
    if r != 0:
        raise ValueError("bgpse_dec_tiles failed")
    return out, ok.astype(bool)


def dec_one_tile(kf: bytes, sigma: bytes, ctr: int, hh: bytes, t: int, ct: bytes, tag: bytes, ra: int = 12, rb: int = 8):
    k, s, h, c, tg = u8(kf), u8(sigma), u8(hh), u8(ct), u8(tag)
    out = np.zeros(len(ct), np.uint8)
    r = _lib.bgpse_dec_one_tile(_p(k), _p(s), ctr, _p(h), t, _p(c), len(ct), _p(tg), _p(out), ra, rb)
    return out if r else None


def v2_encrypt(x: np.ndarray, B: int, rounds: int, S1, S2, R, IV, s: int, nthreads: int = 1) -> np.ndarray:
    y = np.ascontiguousarray(x).reshape(-1).copy()
    r = _lib.v2_encrypt(_p(y), y.size, B, rounds, _p(S1), _p(S2), _p(R), _p(IV), s, nthreads)
    if r != 0:
        raise MemoryError
    return y


def v2_decrypt(x: np.ndarray, B: int, rounds: int, I1, I2, R, IV, s: int, nthreads: int = 1) -> np.ndarray:
    y = np.ascontiguousarray(x).reshape(-1).copy()
    r = _lib.v2_decrypt(_p(y), y.size, B, rounds, _p(I1), _p(I2), _p(R), _p(IV), s, nthreads)
    if r != 0:
        raise MemoryError
    return y


def chaos_pd(enc: bool, buf: np.ndarray, x0: float, y0: float, mu: float, rounds: int = 2, iv: int = 0) -> np.ndarray:
    """Generic chaos permutation-diffusion baseline (csrc/chaos.c). Returns a new uint8 array."""
    y = np.ascontiguousarray(buf, dtype=np.uint8).reshape(-1).copy()
    if _lib.chaos_pd(1 if enc else 0, _p(y), y.size, x0, y0, mu, rounds, iv) != 0:
        raise MemoryError
    return y
