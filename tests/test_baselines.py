import hashlib
import numpy as np
from bgpse import baselines_chaos as bc, native
from bgpse.images import procedural


def test_zaslavsky_reference_values():
    # independent re-computation of Algorithm 1 for the paper's default initial conditions
    import math
    e, r, v = 2.718281828459045, 0.9, 0.5
    mu = (1 - math.exp(-r)) / r
    x, y = 0.1234, 0.5678
    P1, P2 = [], []
    for _ in range(10):
        xn = (x + v * (1 + mu * y) + e * v * mu * math.cos(2 * math.pi * x)) % 1.0
        yn = math.exp(-r) * (y + e * math.cos(2 * math.pi * x))
        x, y = xn, yn
        P1.append(int(math.floor(x * (2 ** 35 - 1))) % 256); P2.append(int(math.floor(y * (2 ** 35 - 1))) % 256)
    c = bc.ChaosAscon()
    assert c.key == bytes(P1[:8] + P2[:8]) and c.nonce_c == bytes(P1[8:10] + P2[8:10]) and len(c.key) == 16


def test_chaos_ascon_roundtrip_and_tamper():
    img = procedural(1, 64); c = bc.ChaosAscon()
    ct, tag = c.encrypt(img, 3)
    assert (c.decrypt(ct, tag, 3, img.shape) == img).all()
    bad = ct.copy(); bad[5] ^= 1
    assert c.decrypt(bad, tag, 3, img.shape) is None
    assert c.decrypt(ct, tag, 4, img.shape) is None          # counter is part of nonce and AD


def test_chaos_ascon_initial_condition_sensitivity():
    a, b = bc.ChaosAscon(0.1234, 0.5678), bc.ChaosAscon(0.1234 + 1e-12, 0.5678)
    assert a.key != b.key


def test_chaos_pd_roundtrip_both_seedings():
    img = procedural(2, 64)
    for seeding in ("hash", "key"):
        c = bc.ChaosPD(b"k" * 32, seeding)
        ct, h = c.encrypt(img)
        assert not (ct.reshape(img.shape) == img).all()
        assert (c.decrypt(ct, h, img.shape) == img).all()


def test_chaos_pd_hash_seeding_gives_frame_wide_change():
    img = procedural(2, 64); img2 = img.copy(); img2[3, 3, 0] ^= 1
    c = bc.ChaosPD(b"k" * 32, "hash"); a, _ = c.encrypt(img); b, _ = c.encrypt(img2)
    assert (a != b).mean() > 0.99
