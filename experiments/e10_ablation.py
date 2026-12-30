"""E10 - ablations.
 (a) variants: S, N (no Pass 1), F (fast-SIV), v2 chain core alone, v2 chain core in front of Ascon-N : sensitivity and cost.
 (b) reduced Ascon rounds (labelled INSECURE, ablation only): frame time and NIST subset on keystream of the all-zero plaintext.
 (c) hybrid ML-KEM session key (needs liboqs-python): reported as 'skipped' if absent."""
from __future__ import annotations
from pathlib import Path

import numpy as np

from .common import det_key, make_scheme, one_byte_change, rng_for, write_csv
from bgpse import benchlib, keys, metrics, nist80022, stats
from bgpse.images import procedural
from bgpse.scheme import Codec
from bgpse.v2core import V2Core


def run(cfg, out: Path, data_root=None):
    c = cfg["e10"]; rng = rng_for(cfg, "e10"); rows = []; key = det_key(cfg, "e10"); size = 256
    img = procedural(5, size); n = img.size
    core = V2Core(key, n, 16384, 2, 1); cn = Codec(key, profile="N", B=16384, nthreads=1)
    variants = {"S (two-pass SIV)": lambda im: Codec(key, profile="S", B=16384, nthreads=1).encrypt(im, 1).ct,
                "N (nonce only, no Pass 1)": lambda im: cn.encrypt(im, 1).ct,
                "F (fast-SIV)": lambda im: Codec(key, profile="F", B=16384, nthreads=1).encrypt(im, 1).ct,
                "v2 chain core alone (no tag)": lambda im: core.encrypt(np.ascontiguousarray(im).reshape(-1)),
                "v2 chain core + Ascon-N": lambda im: cn.encrypt(core.encrypt(np.ascontiguousarray(im).reshape(-1)).reshape(im.shape), 1).ct}
    cs = {k: (lambda f=f: f(img)) for k, f in variants.items()}
    ts = benchlib.run_matrix(cs, 9, 2, seed=cfg["seed"])
    for k, f in variants.items():
        res = []
        for _ in range(60):
            a, b = f(img), f(one_byte_change(img, rng)); npcr, uaci = metrics.npcr_uaci(a, b); res.append((npcr, uaci) + metrics.passes_npcr_uaci(npcr, uaci, n))
        r = np.array(res, float)
        rows.append(dict(part="variants", variant=k, npcr_mean=r[:, 0].mean(), uaci_mean=r[:, 1].mean(), npcr_pass=r[:, 2].mean(), uaci_pass=r[:, 3].mean(),
                         median_ms=stats.summarize(np.array(ts[k]) / 1e6, boot=300)["median"]))
    # (b) reduced rounds
    zero = np.zeros((512, 512, 3), np.uint8); img512 = procedural(5, 512)
    for ra, rb in c["round_pairs"]:
        cc = Codec(key, profile="N", B=16384, nthreads=1, ra=ra, rb=rb)
        t = benchlib.time_ns(lambda: cc.encrypt(img512, 1), 5, 1)
        pall = {}
        for i in range(c["zero_nist_sequences"]):
            ct = cc.encrypt(zero, 1 + i).ct
            for tn, pv in nist80022.run_all(nist80022.bytes_to_bits(ct, 1_000_000)).items():
                pall.setdefault(tn, []).extend(pv if isinstance(pv, (list, tuple, np.ndarray)) else [pv])
        fails = [tn for tn, pv in pall.items() if not nist80022.assess(pv)["proportion_ok"] or not nist80022.assess(pv)["uniformity_ok"]]
        rows.append(dict(part="reduced_rounds_INSECURE", variant=f"pa={ra}, pb={rb}", median_ms=stats.summarize(np.array(t) / 1e6, boot=200)["median"],
                         nist_tests_failed=len(fails), nist_failed_names=";".join(fails), nist_sequences=c["zero_nist_sequences"]))
    rows.append(dict(part="mlkem", variant="hybrid ML-KEM session key", status="available" if keys.have_mlkem() else "skipped (liboqs-python not installed)"))
    write_csv(out / "e10_ablation.csv", rows)
    return rows
