"""Ascon-SIV-Tile: frame encryption / decryption (profiles S, N, F) on top of the native kernels."""
from __future__ import annotations
from dataclasses import dataclass, field

import numpy as np

from . import native, packet
from .keys import frame_keys

PROFILE_IDS = packet.PROFILE_IDS


@dataclass
class EncFrame:
    ctr: int
    sigma: bytes
    ct: np.ndarray
    tags: np.ndarray
    shape: tuple


@dataclass
class Codec:
    """One codec per stream. `k_s` is the session key; `profile` in {S, N, F}; B is the tile size in bytes."""
    k_s: bytes
    device: int = 1
    session: int = 1
    profile: str = "S"
    B: int = 16384
    nthreads: int = 0
    ra: int = 12
    rb: int = 8          # reduced values are for the labelled ablation only
    hdr_cache: dict = field(default_factory=dict)

    def _hdr(self, shape):
        key = tuple(shape)
        if key not in self.hdr_cache:
            h, w, c = shape
            hdr = packet.pack_hdr(self.profile, c, self.device, self.session, h, w, self.B, self.rb, self.ra)
            self.hdr_cache[key] = (hdr, native.hash256(hdr))
        return self.hdr_cache[key]

    def encrypt(self, img: np.ndarray, ctr: int) -> EncFrame:
        hdr, hh = self._hdr(img.shape)
        kf, km = frame_keys(self.k_s, ctr)
        sigma = native.siv(PROFILE_IDS[self.profile], km, ctr, hdr, img, self.B, self.nthreads)
        ct, tags = native.enc_tiles(kf, sigma, ctr, hh, img, self.B, self.nthreads, self.ra, self.rb)
        return EncFrame(ctr, sigma, ct, tags, img.shape)

    def decrypt(self, ef: EncFrame, verify_sigma: bool = True):
        """Returns (image, tile_ok[m], frame_ok). frame_ok recomputes the synthetic IV from the plaintext."""
        hdr, hh = self._hdr(ef.shape)
        kf, km = frame_keys(self.k_s, ef.ctr)
        out, ok = native.dec_tiles(kf, ef.sigma, ef.ctr, hh, ef.ct, ef.tags, self.B, self.nthreads, self.ra, self.rb)
        frame_ok = bool(ok.all())
        if frame_ok and verify_sigma:
            frame_ok = native.siv(PROFILE_IDS[self.profile], km, ef.ctr, hdr, out, self.B, self.nthreads) == ef.sigma
        return out.reshape(ef.shape), ok, frame_ok

    def decrypt_tile(self, shape, ctr: int, t: int, sigma: bytes, tag: bytes, ct: bytes):
        """Receiver that holds only some tiles: authenticate and decrypt tile t alone (None if the tag fails)."""
        _, hh = self._hdr(shape)
        kf, _ = frame_keys(self.k_s, ctr)
        return native.dec_one_tile(kf, sigma, ctr, hh, t, ct, tag, self.ra, self.rb)

    def n_tiles(self, shape) -> int:
        n = int(np.prod(shape))
        return -(-n // self.B)
