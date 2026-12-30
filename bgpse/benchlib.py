"""Benchmark helpers: system info, CPU pinning, randomised-order timing matrix, manifests."""
from __future__ import annotations
import hashlib
import json
import os
import platform
import random
import subprocess
import time
from pathlib import Path

import numpy as np


def _run(cmd) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout.strip()
    except Exception:
        return ""


def sysinfo() -> dict:
    import cryptography, scipy
    info = dict(platform=platform.platform(), python=platform.python_version(), numpy=np.__version__, scipy=scipy.__version__,
                cryptography=cryptography.__version__, cpu_count=os.cpu_count(), time_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                info["cpu_model"] = line.split(":", 1)[1].strip(); break
        info["governor"] = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor").read_text().strip()
    except Exception:
        info.setdefault("governor", "unknown")
    # the Makefile uses `cc` (not `gcc`): record what actually built the library; `gcc` on PATH may be a cross compiler
    cc = _run(["cc", "--version"]); info["cc"] = cc.splitlines()[0] if cc else ""
    info["cc_path"] = _run(["which", "cc"])
    g = _run(["gcc", "--version"]); info["gcc"] = g.splitlines()[0] if g else ""
    info["openssl"] = __import__("cryptography.hazmat.backends.openssl.backend", fromlist=["backend"]).backend.openssl_version_text()
    info["kernel"] = platform.release()
    info["ia32cap"] = os.environ.get("OPENSSL_ia32cap", "")
    return info


def pin(cpus) -> None:
    os.sched_setaffinity(0, set(cpus))


def time_ns(fn, reps: int, warmup: int = 3) -> list[int]:
    for _ in range(warmup):
        fn()
    out = []
    for _ in range(reps):
        t0 = time.perf_counter_ns(); fn(); out.append(time.perf_counter_ns() - t0)
    return out


def run_matrix(cells: dict, reps: int, warmup: int = 3, seed: int = 0) -> dict:
    """cells: name -> zero-argument callable. Executes reps rounds; the order of cells is shuffled in every round.
    Returns name -> list of ns."""
    rng = random.Random(seed)
    for fn in cells.values():
        for _ in range(warmup):
            fn()
    res = {k: [] for k in cells}
    names = list(cells)
    for _ in range(reps):
        rng.shuffle(names)
        for k in names:
            t0 = time.perf_counter_ns(); cells[k](); res[k].append(time.perf_counter_ns() - t0)
    return res


def write_manifest(directory: Path) -> Path:
    entries = {}
    for p in sorted(Path(directory).rglob("*")):
        if p.is_file() and p.name != "MANIFEST.json" and p.suffix in {".csv", ".json", ".txt", ".png", ".md"}:
            entries[str(p.relative_to(directory))] = hashlib.sha256(p.read_bytes()).hexdigest()
    out = Path(directory) / "MANIFEST.json"
    out.write_text(json.dumps(entries, indent=1))
    return out
