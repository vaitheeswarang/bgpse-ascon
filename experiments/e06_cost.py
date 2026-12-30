"""E6 - computational cost.  Frame times (ms) for 256x256x3 and 512x512x3 frames, thread scaling, tile-size sweep, governance cost.
Benchmark discipline: randomised order inside every repetition, warm-up, perf_counter_ns, median / IQR / bootstrap CI.
Run on an otherwise idle machine, `sudo cpupower frequency-set -g performance` first (the harness records the governor)."""
from __future__ import annotations
import os
from pathlib import Path

import numpy as np

from .common import det_key, write_csv
from bgpse import baselines, benchlib, stats
from bgpse.images import procedural
from bgpse.scheme import Codec
from bgpse.v2core import V2Core


def _cells(img, threads, tiles_kib, key):
    n = img.size
    cells = {}
    cells["Ascon-AEAD128 (whole frame, 1 stream)"] = (baselines.plain_ascon(), "baseline", 1, 0)
    for nm in ("AES-256-GCM", "AES-128-GCM", "AES-256-GCM-SIV", "ChaCha20-Poly1305"):
        cells[f"{nm} (whole frame)"] = (baselines.whole_frame(nm), "baseline", 1, 0)
    for nt in threads:
        for prof, label in (("N", "Ascon-SIV-Tile N (nonce)"), ("S", "Ascon-SIV-Tile S (two-pass)"), ("F", "Ascon-SIV-Tile F (fast-SIV)")):
            c = Codec(key, profile=prof, B=16384, nthreads=nt)
            cells[f"{label} T={nt}"] = ((lambda cc: (lambda fr: cc.encrypt(fr, 1)))(c), prof, nt, 16384)
        for nm in ("AES-256-GCM", "ChaCha20-Poly1305"):
            cells[f"{nm} tiled 16KiB T={nt}"] = (baselines.tiled(nm, 16384, nt), "tiled", nt, 16384)
    if n % 16384 == 0:
        for nt in threads[:1]:
            core = V2Core(key, n, 16384, 2, nt)
            cells[f"v2 chain core 2 rounds T={nt}"] = ((lambda cc: (lambda fr: cc.encrypt(np.ascontiguousarray(fr).reshape(-1))))(core), "v2", nt, 16384)
    return cells


def run(cfg, out: Path, data_root=None):
    c = cfg["e06"]; rows = []; key = det_key(cfg, "e06")
    ncpu = os.cpu_count() or 1
    threads = [t for t in c["threads"] if t <= ncpu] or [1]
    try:
        benchlib.pin(range(min(ncpu, max(threads))))
    except Exception:
        pass
    for size in cfg["sizes"]:
        img = procedural(3, size)
        cells = _cells(img, threads, c["tile_sizes_kib"], key)
        res = benchlib.run_matrix({k: (lambda f=f: f(img)) for k, (f, *_r) in cells.items()}, c["reps"], c["warmup"], seed=cfg["seed"])
        for name, ns in res.items():
            s = stats.summarize(np.array(ns) / 1e6, boot=2000)
            meta = cells[name]
            rows.append(dict(experiment="frame_time", size=size, scheme=name, kind=meta[1], threads=meta[2], tile=meta[3], reps=len(ns),
                             median_ms=s["median"], q1_ms=s["q1"], q3_ms=s["q3"], ci_lo_ms=s["ci_lo"], ci_hi_ms=s["ci_hi"],
                             mb_per_s=img.size / 1e6 / (s["median"] / 1e3)))
        print(f"  e06 frame times {size}: done", flush=True)
        # tile-size sweep for Profile S and N; 1 thread and 8 threads (24 threads oversubscribes the 12 physical cores and is noisy for small frames)
        sw = {}
        for nt in sorted({1, min(8, max(threads))}):
            for kib in c["tile_sizes_kib"]:
                for prof in ("S", "N"):
                    cc = Codec(key, profile=prof, B=kib * 1024, nthreads=nt)
                    sw[(prof, kib, nt)] = (lambda cc: (lambda: cc.encrypt(img, 1)))(cc)
        res = benchlib.run_matrix({f"{p}-{k}-{t}": f for (p, k, t), f in sw.items()}, c["reps"], c["warmup"], seed=cfg["seed"] + 1)
        for name, ns in res.items():
            prof, kib, nt = name.split("-"); s = stats.summarize(np.array(ns) / 1e6, boot=2000)
            rows.append(dict(experiment="tile_sweep", size=size, scheme=f"Ascon-SIV-Tile {prof}", kind=prof, threads=int(nt), tile=int(kib) * 1024,
                             reps=len(ns), median_ms=s["median"], q1_ms=s["q1"], q3_ms=s["q3"], ci_lo_ms=s["ci_lo"], ci_hi_ms=s["ci_hi"],
                             mb_per_s=img.size / 1e6 / (s["median"] / 1e3), overhead_bytes_per_frame=16 * (-(-img.size // (int(kib) * 1024))) + 16))
    # governance cost: per-frame ECDH+ECDSA (v1-style) vs session-amortised
    img = procedural(3, 256)
    gov = {"per-frame ECDH+HKDF+AEAD+ECDSA (AES-256-GCM)": baselines.governance_per_frame("AES-256-GCM"),
           "session ECDH once + checkpoint every 16 (AES-256-GCM)": baselines.governance_session("AES-256-GCM", 16)}
    res = benchlib.run_matrix({k: (lambda f=f: f(img)) for k, f in gov.items()}, c["governance_reps"], 2, seed=cfg["seed"] + 2)
    for name, ns in res.items():
        s = stats.summarize(np.array(ns) / 1e6, boot=1000)
        rows.append(dict(experiment="governance", size=256, scheme=name, kind="governance", threads=1, tile=0, reps=len(ns), median_ms=s["median"],
                         q1_ms=s["q1"], q3_ms=s["q3"], ci_lo_ms=s["ci_lo"], ci_hi_ms=s["ci_hi"]))
    write_csv(out / "e06_cost.csv", rows)
    return rows
