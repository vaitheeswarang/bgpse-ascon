"""Datasets and structured test images.

prepare_datasets() downloads the five public corpora used in the study into <root>/raw, draws the deterministic sample
(seed 42), resizes every selected image to the requested resolutions with LANCZOS (as in v1) and stores PNGs under
<root>/processed/<dataset>/<size>/.  load_corpus() iterates over them.  If nothing has been downloaded the loader can fall
back to a procedural corpus (clearly labelled "synthetic") so that every script can be smoke-tested without network."""
from __future__ import annotations
import csv
import hashlib
import io
import tarfile
import urllib.request
import zipfile
from pathlib import Path

import numpy as np
from PIL import Image

COUNTS = {"kodak": 24, "usc_sipi": 39, "bsds500": 200, "div2k": 100, "medmnist": 100}
URLS = {
    "usc_sipi": "https://sipi.usc.edu/database/misc.zip",
    "bsds500": "https://www2.eecs.berkeley.edu/Research/Projects/CS/vision/grouping/BSR/BSR_bsds500.tgz",
    "div2k": "https://data.vision.ee.ethz.ch/cvl/DIV2K/DIV2K_valid_HR.zip",
    "medmnist": "https://zenodo.org/records/10519652/files/pathmnist_64.npz?download=1",
}
MEDMNIST_MD5 = "55aa9c1e0525abe5a6b9d8343a507616"
EXTS = {".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff"}


def _download(url: str, dest: Path, md5: str | None = None) -> Path:
    if dest.exists() and dest.stat().st_size > 0:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (bgpse-ascon dataset downloader)"})
    print(f"downloading {url}")
    with urllib.request.urlopen(req, timeout=120) as r, open(dest.with_suffix(dest.suffix + ".part"), "wb") as f:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            f.write(chunk)
    dest.with_suffix(dest.suffix + ".part").rename(dest)
    if md5:
        got = hashlib.md5(dest.read_bytes()).hexdigest()
        if got != md5:
            raise RuntimeError(f"MD5 mismatch for {dest.name}: {got} != {md5}")
    return dest


def _kodak(raw: Path) -> list[Path]:
    out = []
    for i in range(1, 25):
        out.append(_download(f"https://r0k.us/graphics/kodak/kodak/kodim{i:02d}.png", raw / "kodak" / f"kodim{i:02d}.png"))
    return out


def _extract(archive: Path, target: Path) -> None:
    if target.exists() and any(target.rglob("*")):
        return
    target.mkdir(parents=True, exist_ok=True)
    if archive.suffix == ".zip":
        zipfile.ZipFile(archive).extractall(target)
    else:
        with tarfile.open(archive) as t:
            t.extractall(target, filter="data")


def _list_images(d: Path) -> list[Path]:
    return sorted(p for p in d.rglob("*") if p.suffix.lower() in EXTS)


def _existing_raw(raw_dir: Path | None, name: str):
    """Reuse images already downloaded (read-only) in `raw_dir/<name>` (any sub-folder layout). Returns list of files or None."""
    if raw_dir is None or not (raw_dir / name).is_dir():
        return None
    d = raw_dir / name
    if name == "medmnist":
        npz = sorted(d.rglob("*.npz"))
        return npz or None
    files = _list_images(d)
    if name == "bsds500":
        files = [f for f in files if "images" in f.parts]
    if name == "div2k":
        valid = [f for f in files if any("valid" in part.lower() for part in f.parts)]
        files = valid or files
    return files or None


def prepare_datasets(root: str | Path, which=("kodak", "usc_sipi", "bsds500", "div2k", "medmnist"), sizes=(256, 512), seed: int = 42, counts=None,
                     raw_dir: str | Path | None = None) -> Path:
    """Writes <root>/processed/... and <root>/manifest.csv.  With raw_dir, images already present in raw_dir/<dataset> are used and
    nothing is downloaded for that dataset (raw_dir is never modified); other datasets are downloaded into <root>/raw."""
    root = Path(root); raw = root / "raw"; counts = counts or COUNTS
    raw_dir = Path(raw_dir) if raw_dir else None
    rows = []
    for name in which:
        reuse = _existing_raw(raw_dir, name)
        if reuse is not None and name != "medmnist":
            files = reuse; base = raw_dir
            print(f"{name}: reusing {len(files)} existing images from {raw_dir / name}")
        elif name == "kodak":
            files = _kodak(raw); base = raw
        elif name == "medmnist":
            npz = reuse[0] if reuse else _download(URLS[name], raw / "medmnist" / "pathmnist_64.npz", MEDMNIST_MD5)
            if reuse:
                print(f"medmnist: reusing {npz}")
            d = np.load(npz)
            arr = d["test_images"]
            rng = np.random.default_rng(seed)
            sel = np.sort(rng.choice(len(arr), size=counts[name], replace=False))
            for i in sel:
                img = Image.fromarray(arr[i]).convert("RGB")
                for s in sizes:
                    out = root / "processed" / name / str(s) / f"pathmnist_{i:05d}.png"
                    out.parent.mkdir(parents=True, exist_ok=True)
                    img.resize((s, s), Image.Resampling.LANCZOS).save(out)
                    rows.append((name, out.name, s, "pathmnist test split index %d" % i))
            continue
        else:
            arch = _download(URLS[name], raw / Path(URLS[name]).name)
            ex = raw / name / "extracted"
            _extract(arch, ex)
            files = _list_images(ex)
            if name == "bsds500":
                files = [f for f in files if "images" in f.parts]
            base = raw
        rng = np.random.default_rng(seed)
        if len(files) > counts[name]:
            sel = np.sort(rng.choice(len(files), size=counts[name], replace=False))
            files = [files[i] for i in sel]
        for f in files:
            img = Image.open(f).convert("RGB")
            for s in sizes:
                out = root / "processed" / name / str(s) / (f.stem + ".png")
                out.parent.mkdir(parents=True, exist_ok=True)
                img.resize((s, s), Image.Resampling.LANCZOS).save(out)
                rows.append((name, out.name, s, str(f.relative_to(base))))
    with open(root / "manifest.csv", "w", newline="") as fh:
        w = csv.writer(fh); w.writerow(["dataset", "file", "size", "source"]); w.writerows(rows)
    return root / "manifest.csv"


def procedural(index: int, size: int) -> np.ndarray:
    """Smooth, textured, edge-containing synthetic image (labelled 'synthetic' everywhere it is used)."""
    rng = np.random.default_rng(1000 + index)
    yy, xx = np.mgrid[0:size, 0:size] / size
    img = np.zeros((size, size, 3))
    for c in range(3):
        for _ in range(6):
            fx, fy, ph, amp = rng.uniform(0.5, 9), rng.uniform(0.5, 9), rng.uniform(0, 6.28), rng.uniform(10, 40)
            img[..., c] += amp * np.sin(2 * np.pi * (fx * xx + fy * yy) + ph)
        img[..., c] += 128
    for _ in range(8):
        x0, y0 = rng.integers(0, size - size // 6, 2); w = rng.integers(size // 12, size // 5)
        img[y0:y0 + w, x0:x0 + w] = rng.integers(0, 256, 3)
    img += rng.normal(0, 3, img.shape)
    return np.clip(img, 0, 255).astype(np.uint8)


def load_corpus(root: str | Path | None, sizes=(256, 512), limit: int | None = None, synthetic_fallback: bool = True):
    """Yield (dataset, name, size, HxWx3 uint8). `limit` caps images per (dataset, size) for quick runs."""
    root = Path(root) if root else None
    man = root / "manifest.csv" if root else None
    if man and man.exists():
        seen = {}
        with open(man) as fh:
            for row in csv.DictReader(fh):
                s = int(row["size"])
                if s not in sizes:
                    continue
                key = (row["dataset"], s)
                seen[key] = seen.get(key, 0) + 1
                if limit and seen[key] > limit:
                    continue
                yield row["dataset"], row["file"], s, np.array(Image.open(root / "processed" / row["dataset"] / str(s) / row["file"]).convert("RGB"), dtype=np.uint8)
        return
    if not synthetic_fallback:
        raise FileNotFoundError(f"no manifest.csv in {root}; run scripts/prepare_datasets.py")
    n = limit or 8
    for s in sizes:
        for i in range(n):
            yield "synthetic", f"synthetic_{i:02d}", s, procedural(i, s)


def structured_images(size: int) -> dict[str, np.ndarray]:
    z = np.zeros((size, size, 3), np.uint8)
    imp = z.copy(); imp[size // 2, size // 2] = 255
    xx = np.linspace(0, 255, size).astype(np.uint8)
    ramp = np.broadcast_to(xx[None, :, None], (size, size, 3)).copy()
    cb = ((np.indices((size, size)).sum(0) // 16) % 2 * 255).astype(np.uint8)
    cb = np.stack([cb] * 3, axis=-1)
    return {"zeros": z, "ones": np.full_like(z, 255), "impulse": imp, "ramp": ramp, "checkerboard": cb, "natural_like": procedural(0, size)}


def video_pair(size: int, shift: int = 3) -> tuple[np.ndarray, np.ndarray]:
    """Two consecutive 'video' frames: same synthetic background, a bright square moved by `shift` pixels."""
    a = procedural(1, size).copy(); b = a.copy()
    s = size // 8; y = size // 3; x = size // 3
    a[y:y + s, x:x + s] = (250, 40, 40)
    b[y:y + s, x + shift:x + shift + s] = (250, 40, 40)
    b[y:y + s, x:x + shift] = procedural(1, size)[y:y + s, x:x + shift]
    return a, b
