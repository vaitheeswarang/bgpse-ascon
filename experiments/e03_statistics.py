"""E3 - ciphertext statistics and randomness.
(a) per image: byte entropy, local Shannon entropy against its 95 % acceptance interval, chi-square uniformity, adjacent-byte correlation.
(b) NIST SP 800-22 subset (9 of 15 tests, see bgpse/nist80022.py) over `nist_sequences` sequences of 10^6 bits taken from the ciphertext of
    low-entropy plaintexts (all-zero image under different counters) - the hardest case for a cipher."""
from __future__ import annotations
from pathlib import Path

import numpy as np

from .common import corpus, det_key, make_scheme, rng_for, write_csv
from bgpse import metrics, nist80022
from bgpse.images import structured_images
from bgpse.scheme import Codec


def run(cfg, out: Path, data_root=None):
    rows = []
    lo, hi = metrics.local_entropy_interval()
    rng = rng_for(cfg, "e03")
    for ds, nm, size, img in corpus(cfg, data_root):
        n = img.size
        f = make_scheme("S", det_key(cfg, f"e03-{ds}-{nm}"), n)
        ct = f(img, 1)
        cimg = ct.reshape(img.shape)
        chi, p = metrics.chi_square_uniform(ct)
        le = metrics.local_entropy(ct, rng=rng)
        rows.append(dict(dataset=ds, image=nm, size=size, plain_entropy=metrics.entropy(img), cipher_entropy=metrics.entropy(ct),
                         local_entropy=le, local_entropy_ok=bool(lo <= le <= hi), chi2=chi, chi2_p=p,
                         corr_h=metrics.correlation(cimg, "h", rng=rng), corr_v=metrics.correlation(cimg, "v", rng=rng),
                         corr_d=metrics.correlation(cimg, "d", rng=rng), plain_corr_h=metrics.correlation(img, "h", rng=rng)))
    write_csv(out / "e03_image_statistics.csv", rows)
    # ---- NIST on ciphertext of structured (low-entropy) inputs
    size = 512
    inputs = structured_images(size)
    c = cfg["e03"]; nrows = []; pall = {}
    k = det_key(cfg, "e03-nist")
    codec = Codec(k, profile="S", B=16384, nthreads=0)
    names = list(inputs)
    for i in range(c["nist_sequences"]):
        nm = names[i % len(names)]
        ct = codec.encrypt(inputs[nm], 1000 + i).ct
        bits = nist80022.bytes_to_bits(ct, c["nist_bits"])
        for t, pv in nist80022.run_all(bits).items():
            pall.setdefault(t, []).extend(pv if isinstance(pv, (list, tuple, np.ndarray)) else [pv])
    for t, pv in pall.items():
        a = nist80022.assess(pv)
        nrows.append(dict(test=t, sequences=a["sequences"], proportion=a["proportion"], lo=a["lo"], hi=a["hi"], proportion_ok=a["proportion_ok"],
                          uniformity_p=a["uniformity_p"], uniformity_ok=a["uniformity_ok"], inputs=";".join(names)))
    write_csv(out / "e03_nist.csv", nrows)
    return rows, nrows
