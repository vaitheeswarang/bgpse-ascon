"""E5 - attack-oriented checks.
 (a) keystream/counter reuse: two different plaintexts under the SAME (key, nonce/counter). Fraction of bytes where C1^C2 == P1^P2
     (1.0 = full leak of the plaintext XOR, 1/256 = nothing).
 (a2) shared-content leak under reuse: P2 = P1 with its lower half replaced. Fraction of ciphertext bytes in the UNCHANGED upper half that
     are equal in C1 and C2 (1.0 = the equal region is revealed; ~1/256 = hidden).
 (b) tamper detection: random single-bit flips in ciphertext, tag, sigma or counter -> decrypt must fail.
 (c) tile splicing between two frames (same key) must fail; replay of an old frame under a new counter must fail.
 (d) chosen-plaintext structure: all-zero / all-one / impulse / ramp / checkerboard inputs - ciphertext entropy and bit-balance."""
from __future__ import annotations
from pathlib import Path

import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV

from .common import det_key, make_scheme, rng_for, write_csv
from bgpse import metrics, native
from bgpse.images import procedural, structured_images
from bgpse.scheme import Codec, EncFrame


def run(cfg, out: Path, data_root=None):
    c = cfg["e05"]; rng = rng_for(cfg, "e05"); rows = []
    # ---------------- (a) reuse
    size = 256; n = size * size * 3
    for p in range(c["reuse_pairs"]):
        p1 = procedural(2 * p, size); p2 = procedural(2 * p + 1, size)
        x = (p1 ^ p2).reshape(-1)
        key = det_key(cfg, f"e05-reuse-{p}")
        for name in ("Ascon-fixed-nonce", "AES-256-GCM-fixed-nonce", "S", "N", "F"):
            f = make_scheme(name, key, n)
            c1, c2 = f(p1, 1), f(p2, 1)
            rows.append(dict(check="reuse_xor_leak", scheme=name, pair=p, value=float(((c1 ^ c2) == x).mean())))
        g = AESGCMSIV(key[:32]); a = g.encrypt(bytes(12), p1.tobytes(), b"")[:n]; b = g.encrypt(bytes(12), p2.tobytes(), b"")[:n]
        rows.append(dict(check="reuse_xor_leak", scheme="AES-256-GCM-SIV", pair=p,
                         value=float(((np.frombuffer(a, np.uint8) ^ np.frombuffer(b, np.uint8)) == x).mean())))
    for p in range(c["reuse_pairs"]):
        p1 = procedural(100 + p, size); p2 = p1.copy(); p2[size // 2:] = procedural(300 + p, size)[size // 2:]
        half = n // 2; key = det_key(cfg, f"e05-share-{p}")
        for name in ("Ascon-fixed-nonce", "AES-256-GCM-fixed-nonce", "S", "N", "F"):
            f = make_scheme(name, key, n)
            c1, c2 = f(p1, 1), f(p2, 1)
            rows.append(dict(check="shared_content_leak", scheme=name, pair=p, value=float((c1[:half] == c2[:half]).mean())))
    # ---------------- (b) tamper
    img = procedural(7, 128); codec = Codec(det_key(cfg, "e05-tamper"), B=1024, nthreads=1)
    ef = codec.encrypt(img, 9); detected = {"ct": 0, "tag": 0, "sigma": 0, "counter": 0}; tr = c["tamper_trials"]
    for _ in range(tr):
        k = rng.choice(list(detected))
        ct, tags, sigma, ctr = ef.ct.copy(), ef.tags.copy(), ef.sigma, ef.ctr
        if k == "ct":
            i = int(rng.integers(0, ct.size)); ct[i] ^= np.uint8(1 << int(rng.integers(0, 8)))
        elif k == "tag":
            i = int(rng.integers(0, tags.size)); tags[i] ^= np.uint8(1 << int(rng.integers(0, 8)))
        elif k == "sigma":
            b = bytearray(sigma); b[int(rng.integers(0, 16))] ^= 1 << int(rng.integers(0, 8)); sigma = bytes(b)
        else:
            ctr = ctr + 1
        _, ok, fok = codec.decrypt(EncFrame(ctr, sigma, ct, tags, ef.shape))
        if not fok:
            detected[k] += 1
    # count per kind needs the trials per kind
    for k in detected:
        pass
    rows.append(dict(check="tamper_detected_fraction", scheme="S", pair=-1, value=sum(detected.values()) / tr, detail=str(detected)))
    # ---------------- (c) splice and replay
    other = procedural(8, 128); ef2 = codec.encrypt(other, 9)
    m = codec.n_tiles(img.shape); ok_splice = 0
    for t in range(m):
        ct = ef.ct.copy(); tg = ef.tags.copy()
        ct[t * 1024:(t + 1) * 1024] = ef2.ct[t * 1024:(t + 1) * 1024]; tg[t * 16:(t + 1) * 16] = ef2.tags[t * 16:(t + 1) * 16]
        _, ok, fok = codec.decrypt(EncFrame(ef.ctr, ef.sigma, ct, tg, ef.shape))
        ok_splice += int(fok)
    rows.append(dict(check="splice_accepted_fraction", scheme="S", pair=-1, value=ok_splice / m))
    ef_old = codec.encrypt(img, 9)
    _, ok, fok = codec.decrypt(EncFrame(10, ef_old.sigma, ef_old.ct, ef_old.tags, ef_old.shape))
    rows.append(dict(check="replay_under_new_counter_accepted", scheme="S", pair=-1, value=float(fok)))
    # ---------------- (d) structured inputs
    k = det_key(cfg, "e05-struct")
    for nm, im in structured_images(256).items():
        ct = Codec(k, profile="S", B=16384, nthreads=1).encrypt(im, 1).ct
        bits = np.unpackbits(ct)
        rows.append(dict(check="structured_cipher_entropy", scheme="S", pair=-1, detail=nm, value=float(metrics.entropy(ct))))
        rows.append(dict(check="structured_bit_balance", scheme="S", pair=-1, detail=nm, value=float(bits.mean())))
    write_csv(out / "e05_attacks.csv", rows)
    return rows
