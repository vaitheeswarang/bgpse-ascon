"""E2 - key and counter sensitivity: one flipped key bit, and counter ctr -> ctr+1, same plaintext."""
from __future__ import annotations
from pathlib import Path

import numpy as np

from .common import corpus, det_key, flip_bit, make_scheme, rng_for, write_csv
from bgpse.metrics import npcr_uaci, passes_npcr_uaci


def run(cfg, out: Path, data_root=None):
    c = cfg["e02"]; rows = []
    rng = rng_for(cfg, "e02")
    for ds, nm, size, img in corpus(cfg, data_root):
        n = img.size
        for name in ("S", "N", "F", "v2-2r"):
            for p in range(c["pairs_per_image"]):
                key = det_key(cfg, f"e02-{name}-{ds}-{nm}-{p}")
                key2 = flip_bit(key, int(rng.integers(0, 256)))
                f1, f2 = make_scheme(name, key, n), make_scheme(name, key2, n)
                kinds = {"key_bit": (f1(img, 1), f2(img, 1))}
                if name != "v2-2r":
                    kinds["counter"] = (f1(img, 1), f1(img, 2))
                for kind, (a, b) in kinds.items():
                    npcr, uaci = npcr_uaci(a, b); pn, pu = passes_npcr_uaci(npcr, uaci, n)
                    rows.append(dict(scheme=name, kind=kind, dataset=ds, image=nm, size=size, pair=p, npcr=npcr, uaci=uaci,
                                     npcr_pass=bool(pn), uaci_pass=bool(pu), both_pass=bool(pn and pu)))
    write_csv(out / "e02_key_counter.csv", rows)
    return rows
