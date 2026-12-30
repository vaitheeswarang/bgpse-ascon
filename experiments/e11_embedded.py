"""E11 (optional) - code-size proxy for constrained devices.  Builds the scalar Ascon-AEAD128 core for Cortex-M0+/M3/M4 with
arm-none-eabi-gcc and reports section sizes.  It is a code-size proxy ONLY: no speed, energy or hardware measurement is made."""
from __future__ import annotations
import json
import shutil
import subprocess
from pathlib import Path

from .common import ROOT


def run(cfg, out: Path, data_root=None):
    if not shutil.which("arm-none-eabi-gcc"):
        res = {"status": "skipped", "reason": "arm-none-eabi-gcc not installed (sudo apt install gcc-arm-none-eabi)"}
    else:
        r = subprocess.run([str(ROOT / "cortexm" / "size_report.sh")], capture_output=True, text=True)
        res = {"status": "ran" if r.returncode == 0 else "error", "output": r.stdout, "stderr": r.stderr[-300:]}
    (out / "e11_embedded.json").write_text(json.dumps(res, indent=1))
    return res
