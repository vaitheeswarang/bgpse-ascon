#!/usr/bin/env python3
"""Parse NIST STS `finalAnalysisReport.txt` files into one CSV and a markdown table.
Usage: python3 -m experiments.parse_sts <sts_results_root> <out_prefix>
Pass rule of SP 800-22: proportion of passing sequences inside p_hat +- 3*sqrt(p_hat*(1-p_hat)/m) with p_hat = 0.99, and the
uniformity P-value (P-VALUE column) >= 0.0001.  Template tests with many rows are summarised (worst proportion, number of failing rows)."""
from __future__ import annotations
import csv
import math
import re
import sys
from collections import defaultdict
from pathlib import Path

ROW = re.compile(r"^\s*((?:\d+\s+){10})([0-9.eE+-]+|----)\s*\*?\s+(\d+)\s*/\s*(\d+)\s*(\*?)\s+(\S.*?)\s*$")


def parse_report(text: str):
    rows = []
    for line in text.splitlines():
        m = ROW.match(line)
        if m:
            pv = float(m.group(2)) if m.group(2) != "----" else float("nan")
            rows.append(dict(p_uniformity=pv, passed=int(m.group(3)), total=int(m.group(4)), star=bool(m.group(5)), test=m.group(6).strip()))
    return rows


def evaluate(rows):
    by = defaultdict(list)
    for r in rows:
        by[r["test"]].append(r)
    out = []
    for test, rs in by.items():
        fails = 0; worst = 1.0; minp = 1.0; total = rs[0]["total"]
        ph = 0.99; lo = ph - 3 * math.sqrt(ph * (1 - ph) / total) if total else 0
        for r in rs:
            prop = r["passed"] / r["total"]; worst = min(worst, prop)
            ok = prop >= lo and (math.isnan(r["p_uniformity"]) or r["p_uniformity"] >= 0.0001)
            fails += 0 if ok else 1
            if not math.isnan(r["p_uniformity"]):
                minp = min(minp, r["p_uniformity"])
        out.append(dict(test=test, rows=len(rs), sequences=total, worst_proportion=worst, proportion_lower_bound=lo, min_uniformity_p=minp, rows_failing=fails))
    return out


def main(root: Path, prefix: Path):
    allrows = []
    for rep in sorted(Path(root).rglob("finalAnalysisReport.txt")):
        name = rep.parent.parent.name if rep.parent.name == "AlgorithmTesting" else rep.parent.name
        # the set name is the first path component below `root`
        name = rep.relative_to(root).parts[0]
        name = name[4:] if name.startswith("sts_") else name
        for r in evaluate(parse_report(rep.read_text(errors="replace"))):
            allrows.append(dict(set=name, **r))
    if not allrows:
        print("no finalAnalysisReport.txt found under", root); return 1
    with open(f"{prefix}.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(allrows[0])); w.writeheader(); w.writerows(allrows)
    sets = sorted({r["set"] for r in allrows}); md = []
    md.append("| set | tests (15 families) | rows failing | worst-case family |\n|---|---|---|---|")
    for s in sets:
        rs = [r for r in allrows if r["set"] == s]; fail = [r for r in rs if r["rows_failing"]]
        md.append(f"| {s} | {len(rs)} | {sum(r['rows_failing'] for r in rs)} | {', '.join(sorted(r['test'] for r in fail)) or 'none'} |")
    Path(f"{prefix}.md").write_text("\n".join(md) + "\n"); print("\n".join(md)); return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2])))
