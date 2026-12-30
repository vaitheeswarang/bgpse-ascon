"""E4 - conformance.  Run this FIRST; every other result is only meaningful if it passes.
  1. official Ascon-AEAD128 and Ascon-Hash256 known-answer tests (files in kat/, from the ascon-c repository, NIST SP 800-232 parameters)
     for the native encrypt, native decrypt (incl. tag rejection) and the one-shot hash;
  2. random cross-check native C vs. the independent pure-Python reference (bgpse/ascon_ref.py);
  3. optional cross-check against `pyascon` (`pip install pyascon`, or --pyascon /path/ascon.py);
  4. the package's own pytest suite (lane kernel == scalar, codec round trips, tamper tests)."""
from __future__ import annotations
import importlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import numpy as np

from .common import ROOT, rng_for
from bgpse import ascon_ref, native


def parse_kat(path: Path) -> list[dict]:
    out = []
    for block in path.read_text().split("\n\n"):
        d = {}
        for line in block.strip().splitlines():
            k, _, v = line.partition("="); d[k.strip()] = v.strip()
        if d:
            out.append(d)
    return out


def kat_aead(path: Path) -> dict:
    cases = parse_kat(path); bad = 0; rej = 0
    for d in cases:
        key, nonce, pt, ad, ct = (bytes.fromhex(d[k]) for k in ("Key", "Nonce", "PT", "AD", "CT"))
        c, t = native.aead_enc(key, nonce, ad, pt)
        if c + t != ct:
            bad += 1
        if native.aead_dec(key, nonce, ad, ct[:-16], ct[-16:]) != pt:
            bad += 1
        broken = bytearray(ct); broken[-1] ^= 1
        if native.aead_dec(key, nonce, ad, bytes(broken[:-16]), bytes(broken[-16:])) is None:
            rej += 1
    return dict(cases=len(cases), mismatches=bad, tamper_rejected=rej, tamper_expected=len(cases))


def kat_hash(path: Path) -> dict:
    cases = parse_kat(path)
    bad = sum(native.hash256(bytes.fromhex(d["Msg"])).hex().upper() != d["MD"].upper() for d in cases)
    return dict(cases=len(cases), mismatches=bad)


def random_vs_reference(n: int, rng) -> dict:
    bad = 0
    for _ in range(n):
        L, A = int(rng.integers(0, 70)), int(rng.integers(0, 50))
        k, nn, ad, pt = rng.bytes(16), rng.bytes(16), rng.bytes(A), rng.bytes(L)
        ra, rb = (12, 8) if rng.random() < 0.8 else (int(rng.integers(1, 13)), int(rng.integers(1, 9)))
        c1, t1 = native.aead_enc(k, nn, ad, pt, ra, rb); c2, t2 = ascon_ref.aead128_encrypt(k, nn, ad, pt, ra, rb)
        h1, h2 = native.hash256(pt), ascon_ref.hash256(pt)
        if (c1, t1) != (c2, t2) or h1 != h2:
            bad += 1
    return dict(cases=n, mismatches=bad)


def pyascon_check(n: int, rng, path: str | None) -> dict:
    mod = None
    try:
        if path:
            spec = importlib.util.spec_from_file_location("pyascon_ext", path); mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        else:
            mod = importlib.import_module("ascon")
    except Exception as e:
        return dict(status="not available", reason=str(e)[:120])
    if not hasattr(mod, "ascon_encrypt"):
        return dict(status="not available", reason="module has no ascon_encrypt")
    enc_ok = hash_ok = None; err = ""
    try:
        bad = 0
        for _ in range(n):
            k, nn, ad, pt = rng.bytes(16), rng.bytes(16), rng.bytes(int(rng.integers(0, 40))), rng.bytes(int(rng.integers(0, 70)))
            ref = mod.ascon_encrypt(k, nn, ad, pt, variant="Ascon-AEAD128")
            c, t = native.aead_enc(k, nn, ad, pt)
            bad += (c + t != ref)
        enc_ok = bad
        bad = 0
        for _ in range(n):
            m = rng.bytes(int(rng.integers(0, 100)))
            bad += (mod.ascon_hash(m, variant="Ascon-Hash256", hashlength=32) != native.hash256(m))
        hash_ok = bad
    except Exception as e:
        err = str(e)[:160]
    return dict(status="ran" if not err else "error", aead_mismatches=enc_ok, hash_mismatches=hash_ok, error=err, cases=n)


def run(cfg, out: Path, data_root=None, pyascon_path: str | None = None):
    rng = rng_for(cfg, "e04"); res = {}
    kdir = ROOT / "kat"
    for name, fn, fname in (("official_aead128_kat", kat_aead, "LWC_AEAD_KAT_128_128.txt"), ("official_hash256_kat", kat_hash, "LWC_HASH_KAT_128_256.txt")):
        p = kdir / fname
        res[name] = fn(p) if p.exists() else dict(status="file missing: run scripts/fetch_kats.sh")
    res["random_vs_pure_python"] = random_vs_reference(cfg["e04"]["random_cases"], rng)
    res["pyascon"] = pyascon_check(min(cfg["e04"]["random_cases"], 2000), rng, pyascon_path or os.environ.get("PYASCON"))
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", str(ROOT / "tests" / "test_core.py")], capture_output=True, text=True, cwd=ROOT)
    res["pytest_core"] = dict(returncode=r.returncode, tail=r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr[-200:])
    ok = (res["official_aead128_kat"].get("mismatches") == 0 and res["official_aead128_kat"].get("tamper_rejected") == res["official_aead128_kat"].get("tamper_expected")
          and res["official_hash256_kat"].get("mismatches") == 0 and res["random_vs_pure_python"]["mismatches"] == 0 and res["pytest_core"]["returncode"] == 0)
    if res["pyascon"].get("status") == "ran":
        ok = ok and not res["pyascon"].get("aead_mismatches") and not res["pyascon"].get("hash_mismatches")
    res["conformant"] = bool(ok)
    (out / "e04_conformance.json").write_text(json.dumps(res, indent=1))
    return res
