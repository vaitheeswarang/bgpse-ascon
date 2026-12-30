import math
import numpy as np
from bgpse import metrics, nist80022 as nist, stats


def test_wu_critical_values_match_published_256x256():
    # Wu et al. 2011, 256x256 grayscale, alpha = 0.05: NPCR* = 99.5693 %, UACI in (33.2824, 33.6447) %
    n = 256 * 256
    assert abs(metrics.npcr_critical(n) - 99.5693) < 5e-4
    lo, hi = metrics.uaci_interval(n)
    assert abs(lo - 33.2824) < 2e-3 and abs(hi - 33.6447) < 2e-3


def test_random_images_have_ideal_npcr_uaci():
    # an ideal cipher fails each alpha = 0.05 test about 5 % of the time, so check the pass rate over many pairs
    rng = np.random.default_rng(0)
    ok = []
    for _ in range(60):
        a = rng.integers(0, 256, 128 * 128 * 3, dtype=np.uint8); b = rng.integers(0, 256, a.size, dtype=np.uint8)
        npcr, uaci = metrics.npcr_uaci(a, b)
        assert abs(npcr - 99.609) < 0.1 and abs(uaci - 33.4635) < 0.3
        ok.append(metrics.passes_npcr_uaci(npcr, uaci, a.size))
    ok = np.array(ok)
    assert ok.mean() > 0.88


def test_entropy_and_chi():
    rng = np.random.default_rng(1)
    x = rng.integers(0, 256, 100000, dtype=np.uint8)
    assert metrics.entropy(x) > 7.99
    assert metrics.chi_square_uniform(x)[1] > 0.001
    assert metrics.entropy(np.zeros(1000, np.uint8)) == 0


def test_local_entropy_interval_contains_random():
    lo, hi = metrics.local_entropy_interval(reps=300)
    rng = np.random.default_rng(2)
    v = metrics.local_entropy(rng.integers(0, 256, 512 * 512, dtype=np.uint8), rng=rng)
    assert lo - 0.01 < v < hi + 0.01


def test_nist_random_passes_and_biased_fails():
    rng = np.random.default_rng(3)
    good = [nist.run_all(nist.bytes_to_bits(rng.integers(0, 256, 125000, dtype=np.uint8))) for _ in range(40)]
    for name in nist.TESTS:
        for k in range(len(good[0][name])):
            a = nist.assess([g[name][k] for g in good])
            assert a["proportion"] >= 0.9, (name, a)
    bias = (rng.random(1000000) < 0.52).astype(np.uint8)
    res = nist.run_all(bias)
    assert res["Frequency"][0] < 0.01 and res["Runs"][0] < 0.01
    ctr = np.tile(np.array([0, 1], np.uint8), 500000)
    assert nist.runs(ctr)[0] < 0.01 and nist.dft(ctr)[0] < 0.01 and nist.serial(ctr)[0] < 0.01


def test_stats():
    p = stats.holm([0.01, 0.04, 0.03])
    assert p[0] <= p[2] <= 1
    s = stats.summarize(np.arange(100.0), boot=200)
    assert s["median"] == 49.5
    assert abs(stats.hodges_lehmann([1, 2, 3]) - 2) < 1e-9
