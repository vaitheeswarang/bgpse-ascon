"""Independent pure-Python implementation of Ascon-AEAD128 and Ascon-Hash256 (SP 800-232 parameters).
Written separately from the C code so that the two can be compared. Slow; for tests and conformance only."""
from __future__ import annotations

M64 = (1 << 64) - 1
RC = [0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B]
IV_AEAD128 = 0x00001000808C0001
IV_HASH256 = 0x0000080100CC0002


def _ror(x, n):
    return ((x >> n) | (x << (64 - n))) & M64


def permutation(S, rounds=12):
    x0, x1, x2, x3, x4 = S
    for c in RC[12 - rounds:]:
        x2 ^= c
        x0 ^= x4; x4 ^= x3; x2 ^= x1
        t0 = (~x0 & M64) & x1; t1 = (~x1 & M64) & x2; t2 = (~x2 & M64) & x3
        t3 = (~x3 & M64) & x4; t4 = (~x4 & M64) & x0
        x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0
        x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 = ~x2 & M64
        x0 ^= _ror(x0, 19) ^ _ror(x0, 28)
        x1 ^= _ror(x1, 61) ^ _ror(x1, 39)
        x2 ^= _ror(x2, 1) ^ _ror(x2, 6)
        x3 ^= _ror(x3, 10) ^ _ror(x3, 17)
        x4 ^= _ror(x4, 7) ^ _ror(x4, 41)
    return [x0, x1, x2, x3, x4]


def _w(b):  # little-endian bytes -> int
    return int.from_bytes(b, "little")


def _b(v, n=8):
    return (v & ((1 << (8 * n)) - 1)).to_bytes(n, "little")


def aead128_encrypt(key: bytes, nonce: bytes, ad: bytes, pt: bytes, ra=12, rb=8):
    K0, K1 = _w(key[:8]), _w(key[8:])
    S = [IV_AEAD128, K0, K1, _w(nonce[:8]), _w(nonce[8:])]
    S = permutation(S, ra); S[3] ^= K0; S[4] ^= K1
    if ad:
        a = ad + b"\x01" + b"\x00" * ((-len(ad) - 1) % 16)
        for i in range(0, len(a), 16):
            S[0] ^= _w(a[i:i + 8]); S[1] ^= _w(a[i + 8:i + 16]); S = permutation(S, rb)
    S[4] ^= 1 << 63
    ct = b""
    full = len(pt) - len(pt) % 16
    for i in range(0, full, 16):
        S[0] ^= _w(pt[i:i + 8]); S[1] ^= _w(pt[i + 8:i + 16])
        ct += _b(S[0]) + _b(S[1]); S = permutation(S, rb)
    last = pt[full:]
    blk = last + b"\x01" + b"\x00" * (15 - len(last))
    S[0] ^= _w(blk[:8]); S[1] ^= _w(blk[8:])
    ct += (_b(S[0]) + _b(S[1]))[:len(last)]
    S[2] ^= K0; S[3] ^= K1; S = permutation(S, ra); S[3] ^= K0; S[4] ^= K1
    return ct, _b(S[3]) + _b(S[4])


def aead128_decrypt(key: bytes, nonce: bytes, ad: bytes, ct: bytes, tag: bytes, ra=12, rb=8):
    K0, K1 = _w(key[:8]), _w(key[8:])
    S = [IV_AEAD128, K0, K1, _w(nonce[:8]), _w(nonce[8:])]
    S = permutation(S, ra); S[3] ^= K0; S[4] ^= K1
    if ad:
        a = ad + b"\x01" + b"\x00" * ((-len(ad) - 1) % 16)
        for i in range(0, len(a), 16):
            S[0] ^= _w(a[i:i + 8]); S[1] ^= _w(a[i + 8:i + 16]); S = permutation(S, rb)
    S[4] ^= 1 << 63
    pt = b""
    full = len(ct) - len(ct) % 16
    for i in range(0, full, 16):
        c0, c1 = _w(ct[i:i + 8]), _w(ct[i + 8:i + 16])
        pt += _b(S[0] ^ c0) + _b(S[1] ^ c1); S[0], S[1] = c0, c1; S = permutation(S, rb)
    last = ct[full:]
    st = _b(S[0]) + _b(S[1])
    pt += bytes(a ^ b for a, b in zip(st, last))
    st = last + st[len(last):]
    st = bytearray(st); st[len(last)] ^= 1
    S[0], S[1] = _w(bytes(st[:8])), _w(bytes(st[8:]))
    S[2] ^= K0; S[3] ^= K1; S = permutation(S, ra); S[3] ^= K0; S[4] ^= K1
    return pt if (_b(S[3]) + _b(S[4])) == tag else None


def hash256(msg: bytes) -> bytes:
    S = permutation([IV_HASH256, 0, 0, 0, 0], 12)
    full = len(msg) - len(msg) % 8
    for i in range(0, full, 8):
        S[0] ^= _w(msg[i:i + 8]); S = permutation(S, 12)
    last = msg[full:]
    S[0] ^= _w(last + b"\x01" + b"\x00" * (7 - len(last))); S = permutation(S, 12)
    out = b""
    for i in range(4):
        out += _b(S[0])
        if i < 3:
            S = permutation(S, 12)
    return out
