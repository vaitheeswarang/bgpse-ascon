import os
import pytest
from bgpse.ledger import merkle
from bgpse.ledger.cluster import run_cluster


def test_merkle_proofs():
    for n in (1, 2, 3, 7, 8, 13):
        leaves = [bytes([i]) * 16 for i in range(n)]
        r = merkle.root(leaves)
        for i in range(n):
            assert merkle.verify(leaves[i], merkle.proof(leaves, i), r)
        assert not merkle.verify(b"x" * 16, merkle.proof(leaves, 0), r)


def test_happy_path_and_attacks():
    r = run_cluster(V=4, n_tx=60, inflight=16, port0=26100)
    assert r["committed"] == 60 and r["safe"] and r["views"] == 0
    for name, a in r["attacks"].items():
        assert a["accepted"] == 0 and a["rejected"] == a["sent"], name


@pytest.mark.skipif(os.environ.get("BGPSE_FAST_TESTS") == "1", reason="slow")
@pytest.mark.parametrize("faults,port", [({0: {"kind": "silent"}}, 26200), ({3: {"kind": "silent"}}, 26300), ({0: {"kind": "equivocate"}}, 26400)])
def test_faults_keep_safety_and_liveness(faults, port):
    r = run_cluster(V=4, n_tx=60, mode="open", rate=100, port0=port, faults=faults, view_timeout=0.6, attacks=False)
    assert r["safe"] and r["committed"] == 60 and r["timeouts"] == 0
