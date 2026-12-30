import os
import numpy as np
import pytest

from bgpse import ascon_ref, native, packet
from bgpse.keys import frame_keys
from bgpse.scheme import Codec

RNG = np.random.default_rng(1)


def test_published_vectors_via_reference():
    # Ascon-Hash256 of the empty string (SP 800-232 example value)
    assert ascon_ref.hash256(b"").hex().upper() == "0B3BE5850F2F6B98CAF29F8FDEA89B64A1FA70AA249B8F839BD53BAA304D92B2"
    assert native.hash256(b"").hex().upper() == "0B3BE5850F2F6B98CAF29F8FDEA89B64A1FA70AA249B8F839BD53BAA304D92B2"


def test_hash_matches_reference_all_lengths():
    for n in list(range(0, 70)) + [255, 256, 1000]:
        m = os.urandom(n)
        assert native.hash256(m) == ascon_ref.hash256(m), n


@pytest.mark.parametrize("n", list(range(0, 40)) + [63, 64, 65, 1000])
@pytest.mark.parametrize("adl", [0, 1, 15, 16, 17, 44])
def test_aead_matches_reference(n, adl):
    k, nn, ad, pt = os.urandom(16), os.urandom(16), os.urandom(adl), os.urandom(n)
    ct, tag = native.aead_enc(k, nn, ad, pt)
    rct, rtag = ascon_ref.aead128_encrypt(k, nn, ad, pt)
    assert (ct, tag) == (rct, rtag)
    assert native.aead_dec(k, nn, ad, ct, tag) == pt
    assert ascon_ref.aead128_decrypt(k, nn, ad, ct, tag) == pt
    if n:
        bad = bytes([ct[0] ^ 1]) + ct[1:]
        assert native.aead_dec(k, nn, ad, bad, tag) is None


def test_reduced_rounds_match_reference():
    k, nn, ad, pt = os.urandom(16), os.urandom(16), os.urandom(5), os.urandom(50)
    assert native.aead_enc(k, nn, ad, pt, 12, 6) == ascon_ref.aead128_encrypt(k, nn, ad, pt, 12, 6)


@pytest.mark.parametrize("profile", ["S", "N", "F"])
@pytest.mark.parametrize("shape,B", [((64, 64, 3), 1024), ((60, 50, 3), 1024), ((32, 32, 3), 4096), ((33, 31, 3), 2048)])
def test_codec_roundtrip_and_lane_equals_scalar(profile, shape, B):
    img = RNG.integers(0, 256, shape, dtype=np.uint8)
    c = Codec(os.urandom(32), profile=profile, B=B, nthreads=2)
    ef = c.encrypt(img, 7)
    out, ok, fok = c.decrypt(ef)
    assert ok.all() and fok and (out == img).all()
    # independent check of every tile against the scalar C routine and the pure-Python reference
    hdr, hh = c._hdr(shape)
    kf, km = frame_keys(c.k_s, 7)
    flat = img.reshape(-1)
    n = flat.size
    for t in range(-(-n // B)):
        tile = flat[t * B:(t + 1) * B].tobytes()
        nonce = bytearray(ef.sigma)
        for i in range(4):
            nonce[i] ^= (t >> (8 * i)) & 255
        ad = hh + (7).to_bytes(8, "little") + t.to_bytes(4, "little")
        sct, stag = native.aead_enc(kf, bytes(nonce), ad, tile)
        assert sct == ef.ct[t * B:t * B + len(tile)].tobytes()
        assert stag == ef.tags[t * 16:(t + 1) * 16].tobytes()
        if t < 2:
            assert ascon_ref.aead128_encrypt(kf, bytes(nonce), ad, tile) == (sct, stag)


def test_tamper_and_tile_independence():
    img = RNG.integers(0, 256, (64, 64, 3), dtype=np.uint8)
    c = Codec(os.urandom(32), profile="S", B=1024)
    ef = c.encrypt(img, 3)
    ct = ef.ct.copy(); ct[5] ^= 1
    from bgpse.scheme import EncFrame
    out, ok, fok = c.decrypt(EncFrame(3, ef.sigma, ct, ef.tags, ef.shape))
    assert not fok and not ok[0] and ok[1:].all()
    # a single tile decrypts on its own
    t = 4
    one = c.decrypt_tile(ef.shape, 3, t, ef.sigma, ef.tags[t * 16:(t + 1) * 16].tobytes(), ef.ct[t * 1024:(t + 1) * 1024].tobytes())
    assert one is not None and (one == img.reshape(-1)[t * 1024:(t + 1) * 1024]).all()
    # splicing a tile from another frame fails
    ef2 = c.encrypt(img, 4)
    assert c.decrypt_tile(ef.shape, 3, t, ef.sigma, ef2.tags[t * 16:(t + 1) * 16].tobytes(), ef2.ct[t * 1024:(t + 1) * 1024].tobytes()) is None
    # wrong sigma fails
    assert c.decrypt_tile(ef.shape, 3, t, ef2.sigma, ef.tags[t * 16:(t + 1) * 16].tobytes(), ef.ct[t * 1024:(t + 1) * 1024].tobytes()) is None


def test_profile_s_sigma_changes_with_content_and_counter():
    img = RNG.integers(0, 256, (64, 64, 3), dtype=np.uint8)
    c = Codec(os.urandom(32), profile="S", B=1024)
    a = c.encrypt(img, 1)
    img2 = img.copy(); img2[10, 10, 1] ^= 1
    b = c.encrypt(img2, 1)
    d = c.encrypt(img, 2)
    assert a.sigma != b.sigma and a.sigma != d.sigma
    assert c.encrypt(img, 1).sigma == a.sigma  # deterministic for the same (key, counter, content)


def test_packet_roundtrip():
    img = RNG.integers(0, 256, (32, 32, 3), dtype=np.uint8)
    c = Codec(os.urandom(32), B=1024)
    ef = c.encrypt(img, 9)
    buf = packet.pack_frame(9, ef.sigma, ef.ct, ef.tags)
    ctr, sigma, ct, tags = packet.unpack_frame(buf, ef.ct.size)
    assert ctr == 9 and sigma == ef.sigma and (ct == ef.ct).all() and (tags == ef.tags).all()
