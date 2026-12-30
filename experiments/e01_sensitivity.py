"""E1 - plaintext sensitivity: NPCR/UACI of ciphertexts for a one-byte plaintext change, same key and counter.
Decision rule: Wu et al. (2011) critical values, alpha = 0.05, applied with N = number of ciphertext bytes.
Even an ideal random source passes each test in only ~95 % of instances (~90 % for both), so a scheme is judged by whether its
pass proportion is consistent with 0.95 per test (3-sigma binomial lower bound, see make_report.py), and is compared with the
'ideal-random' reference rows written here (independent uniform byte arrays of the same length - a reference, not a cipher)."""
from __future__ import annotations
from pathlib import Path

import numpy as np

from .common import corpus, det_key, make_scheme, one_byte_change, rng_for, write_csv
from bgpse.metrics import npcr_uaci, passes_npcr_uaci


def run(cfg, out: Path, data_root=None):
    c = cfg["e01"]; rows = []
    rng = rng_for(cfg, "e01")
    imgs = corpus(cfg, data_root)
    for si, name in enumerate(c["schemes"]):
        for ds, nm, size, img in imgs:
            n = img.size
            f = make_scheme(name, det_key(cfg, f"e01-{name}-{ds}-{nm}"), n)
            for p in range(c["pairs_per_image"]):
                img2 = one_byte_change(img, rng)
                a, b = f(img, 1), f(img2, 1)
                npcr, uaci = npcr_uaci(a, b)
                pn, pu = passes_npcr_uaci(npcr, uaci, n)
                rows.append(dict(scheme=name, dataset=ds, image=nm, size=size, pair=p, npcr=npcr, uaci=uaci, npcr_pass=bool(pn), uaci_pass=bool(pu),
                                 both_pass=bool(pn and pu)))
        print(f"  e01 {name}: done", flush=True)
    for ds, nm, size, img in imgs:
        for p in range(c["pairs_per_image"]):
            a, b = rng.integers(0, 256, img.size, dtype=np.uint8), rng.integers(0, 256, img.size, dtype=np.uint8)
            npcr, uaci = npcr_uaci(a, b); pn, pu = passes_npcr_uaci(npcr, uaci, img.size)
            rows.append(dict(scheme="ideal-random", dataset=ds, image=nm, size=size, pair=p, npcr=npcr, uaci=uaci, npcr_pass=bool(pn), uaci_pass=bool(pu), both_pass=bool(pn and pu)))
    write_csv(out / "e01_sensitivity.csv", rows)
    return rows
