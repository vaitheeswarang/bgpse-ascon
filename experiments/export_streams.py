#!/usr/bin/env python3
"""Export bit streams for the OFFICIAL NIST SP 800-22 test suite (arcetri/sts, `./sts -F r file`).
Each stream = N consecutive sequences of 1,048,576 bits (STS default); written as raw bytes (131,072 bytes per sequence).
Sets
  proposed_real      ciphertext of the proposed scheme (Profile S) on real images (up to 2 disjoint segments per image)
  proposed_lowent    Profile S on low-entropy inputs (zeros, ones, impulse, ramp, checkerboard, natural-like), one segment per (input, counter)
  c_ascon_real       Chaos-Based Ascon C1 (re-implementation), real images
  pd_hash_real       generic chaos permutation-diffusion, hash-seeded, real images
  pd_key_real        same, key-seeded
  ascon_real         plain Ascon-AEAD128 whole frame (counter nonce), real images
  aesgcm_real        AES-256-GCM, real images
  CONTROL_random     os-independent PRNG bytes (positive control: must pass)
  CONTROL_plaintext  the unencrypted images (negative control: must fail most tests)
Usage: python3 -m experiments.export_streams --data-root data --out streams [--n 1000] [--only proposed_real,CONTROL_random]"""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from experiments.common import corpus, det_key, load_cfg   # noqa: E402
from experiments.e12_baselines import _Ctx                  # noqa: E402
from bgpse.images import structured_images                  # noqa: E402
from bgpse.scheme import Codec                              # noqa: E402

SEQ_BYTES = 131072


def _segments(buf: np.ndarray, per_image: int):
    flat = np.ascontiguousarray(buf).reshape(-1)
    for k in range(min(per_image, flat.size // SEQ_BYTES)):
        yield flat[k * SEQ_BYTES:(k + 1) * SEQ_BYTES]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="full"); ap.add_argument("--data-root", default=None)
    ap.add_argument("--out", default="streams"); ap.add_argument("--n", type=int, default=1000); ap.add_argument("--only", default=None)
    a = ap.parse_args()
    cfg = load_cfg(a.config); out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    imgs = corpus(cfg, a.data_root); n = a.n
    want = None if not a.only else set(a.only.split(","))
    index = {}

    def emit(name, gen):
        if want and name not in want:
            return
        got = 0
        with open(out / f"{name}.bin", "wb") as fh:
            for seg in gen:
                fh.write(seg.tobytes()); got += 1
                if got >= n:
                    break
        index[name] = dict(sequences=got, bits_per_sequence=SEQ_BYTES * 8, requested=n)
        print(f"{name}: {got} sequences", flush=True)
        if got < n:
            print(f"  WARNING: only {got} < {n} sequences available; add images or lower --n")

    def per_scheme(scheme):
        def gen():
            for ds, nm, size, img in imgs:
                ctx = _Ctx(cfg, f"stream-{scheme}-{ds}-{nm}", img.size)
                ct, _ = ctx.enc(scheme, img, 1)
                yield from _segments(ct, 2)
        return gen()

    emit("proposed_real", per_scheme("proposed"))
    emit("c_ascon_real", per_scheme("C-Ascon")); emit("pd_hash_real", per_scheme("PD-hash")); emit("pd_key_real", per_scheme("PD-key"))
    emit("ascon_real", per_scheme("Ascon")); emit("aesgcm_real", per_scheme("AES-GCM"))

    def lowent():
        ins = structured_images(512); codec = Codec(det_key(cfg, "streams-lowent"), profile="S", B=16384, nthreads=0); c = 0
        while True:
            for nm, im in ins.items():
                c += 1
                yield next(_segments(codec.encrypt(im, c).ct, 1))
    emit("proposed_lowent", lowent())
    emit("CONTROL_random", (np.random.default_rng(1234 + i).integers(0, 256, SEQ_BYTES, dtype=np.uint8) for i in range(n)))
    emit("CONTROL_plaintext", (s for ds, nm, size, img in imgs for s in _segments(img, 2)))
    (out / "index.json").write_text(json.dumps(index, indent=1))


if __name__ == "__main__":
    main()
