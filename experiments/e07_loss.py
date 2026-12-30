"""E7 - tolerance to packet loss without retransmission.  One datagram = one tile (B = 1024 B payload + 48 B header).
Schemes compared under the SAME loss pattern (paired):
  * Ascon-SIV-Tile S: every received tile authenticates and decrypts on its own; missing tiles are concealed.
  * whole-frame AEAD (Ascon-AEAD128 or AES-256-GCM over the full frame, fragmented into the same number of datagrams):
    one lost datagram => the tag cannot be checked => the frame is discarded.
Two scenarios: 'video' (frame t is delivered after frame t-1; discard => previous frame is shown; tiles => temporal concealment) and
'still' (no previous frame; discard => mid-grey; tiles => spatial concealment).  Bernoulli loss; bursts via Gilbert-Elliott in addition.
If tc-netem/netns is available the same code runs end to end (scripts/netns_run.sh); `udp_check` adds a real loopback UDP transfer."""
from __future__ import annotations
from pathlib import Path

import numpy as np

from .common import corpus, det_key, rng_for, write_csv
from bgpse import metrics, native
from bgpse.conceal import conceal_spatial, missing_mask
from bgpse.images import procedural, video_pair
from bgpse.netemu import link, udp
from bgpse.scheme import Codec


def _lost_mask(m, p, rng, burst):
    if not burst:
        return rng.random(m) < p
    d, _ = link.simulate_link([1000] * m, np.zeros(m), rate_bps=1e12, delay_s=0, jitter_s=0, loss=0.5 if p > 0 else 0.0,
                              queue_bytes=1 << 40, rng=rng, burst=(p / 0.5 * 0.25 / (1 - p / 0.5 * 0.25 + 1e-9) if p > 0 else 0.0, 0.25))
    return ~d


def _tile_receive(codec, ef, lost, prev):
    tags = ef.tags.copy().reshape(-1, 16)
    tags[lost] ^= 1                       # a lost datagram is equivalent to a tile whose tag cannot verify
    out, ok, _ = codec.decrypt(type(ef)(ef.ctr, ef.sigma, ef.ct, tags.reshape(-1), ef.shape), verify_sigma=False)
    flat = out.reshape(-1)
    miss = missing_mask(flat.size, codec.B, ok)
    return conceal_spatial(flat, miss, ef.shape, prev), float(ok.mean())


def run(cfg, out: Path, data_root=None):
    c = cfg["e07"]; rows = []; B = c["B"]
    rng = rng_for(cfg, "e07")
    sizes = [256]
    for size in sizes:
        codec = Codec(det_key(cfg, "e07"), profile="S", B=B, nthreads=1)
        still = [(ds, nm, im) for ds, nm, s, im in corpus(cfg, data_root) if s == size][: c["images"]]
        scen = [("still", f"{ds}/{nm}", im, None) for ds, nm, im in still]
        a, b = video_pair(size)
        scen.append(("video", "synthetic_video_pair", b, a))
        for kind, name, img, prev in scen:
            ef = codec.encrypt(img, 5); m = codec.n_tiles(img.shape)
            for burst in (False, True):
                for p in c["losses"]:
                    for t in range(c["trials"]):
                        lost = _lost_mask(m, p, rng, burst)
                        rec, frac = _tile_receive(codec, ef, lost, prev)
                        whole_ok = not lost.any()
                        shown = img if whole_ok else (prev if prev is not None else np.full_like(img, 128))
                        for scheme, im_out, fr in (("Ascon-SIV-Tile S (tiles)", rec, frac), ("whole-frame AEAD", shown, 1.0 if whole_ok else 0.0)):
                            rows.append(dict(size=size, scenario=kind, image=name, burst=burst, loss=p, trial=t, scheme=scheme, packets=m,
                                             lost=int(lost.sum()), authenticated_fraction=fr, psnr=min(99.0, metrics.psnr(img, im_out)), ssim=metrics.ssim(img, im_out)))
    write_csv(out / "e07_loss.csv", rows)
    if c.get("udp_check"):
        codec = Codec(det_key(cfg, "e07u"), profile="S", B=B, nthreads=1); img = procedural(3, 256); urows = []
        for p in (0.0, 0.03):
            rec, info, ok = udp.loopback_roundtrip(codec, img, 5, p, seed=3)
            urows.append(dict(loss=p, tiles=info["tiles"], sent=info["sent"], received=info["received"], auth_fail=info["auth_fail"],
                              psnr=min(99.0, metrics.psnr(img, rec)), ssim=metrics.ssim(img, rec)))
        write_csv(out / "e07_udp_loopback.csv", urows)
    return rows
