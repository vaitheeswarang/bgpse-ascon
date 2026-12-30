"""NIST SP 800-22 statistical tests (subset): frequency, block frequency, runs, longest run of ones, binary matrix rank,
spectral (DFT), serial, approximate entropy, cumulative sums.  9 of the 15 tests; the remaining six (templates,
universal, random excursions) are NOT implemented here.  For the final paper also run the official NIST STS or state
clearly that a subset was used.  Each test returns a list of p-values."""
from __future__ import annotations
import math

import numpy as np
from scipy import special, stats as sps


def bytes_to_bits(b: np.ndarray, nbits: int | None = None) -> np.ndarray:
    bits = np.unpackbits(b.reshape(-1))
    return bits[:nbits] if nbits else bits


def frequency(bits):
    n = bits.size; s = abs(int(2 * bits.sum(dtype=np.int64) - n)) / math.sqrt(n)
    return [math.erfc(s / math.sqrt(2))]


def block_frequency(bits, M=128):
    N = bits.size // M
    pi = bits[:N * M].reshape(N, M).mean(axis=1)
    chi = 4.0 * M * float(((pi - 0.5) ** 2).sum())
    return [float(special.gammaincc(N / 2.0, chi / 2.0))]


def runs(bits):
    n = bits.size; pi = bits.mean()
    if abs(pi - 0.5) >= 2.0 / math.sqrt(n):
        return [0.0]
    v = 1 + int(np.count_nonzero(bits[1:] != bits[:-1]))
    return [math.erfc(abs(v - 2.0 * n * pi * (1 - pi)) / (2.0 * math.sqrt(2.0 * n) * pi * (1 - pi)))]


def _longest_run(block):
    # longest run of ones in each row of a 2-D 0/1 array
    best = np.zeros(block.shape[0], dtype=np.int64); cur = np.zeros(block.shape[0], dtype=np.int64)
    for j in range(block.shape[1]):
        cur = (cur + 1) * block[:, j]
        best = np.maximum(best, cur)
    return best


def longest_run(bits):
    n = bits.size
    if n >= 750000:
        M, K, pis, edges = 10000, 6, [0.0882, 0.2092, 0.2483, 0.1933, 0.1208, 0.0675, 0.0727], (10, 11, 12, 13, 14, 15, 16)
    elif n >= 6272:
        M, K, pis, edges = 128, 5, [0.1174, 0.2430, 0.2493, 0.1752, 0.1027, 0.1124], (4, 5, 6, 7, 8, 9)
    else:
        raise ValueError("sequence too short")
    N = n // M
    lr = _longest_run(bits[:N * M].reshape(N, M))
    lr = np.clip(lr, edges[0], edges[-1]) - edges[0]
    v = np.bincount(lr, minlength=K + 1)[:K + 1].astype(np.float64)
    pis = np.array(pis)
    chi = float(((v - N * pis) ** 2 / (N * pis)).sum())
    return [float(special.gammaincc(K / 2.0, chi / 2.0))]


def _gf2_rank(rows):
    rank = 0
    rows = list(rows)
    for bit in range(31, -1, -1):
        piv = None
        for i in range(rank, len(rows)):
            if (rows[i] >> bit) & 1:
                piv = i; break
        if piv is None:
            continue
        rows[rank], rows[piv] = rows[piv], rows[rank]
        for i in range(len(rows)):
            if i != rank and (rows[i] >> bit) & 1:
                rows[i] ^= rows[rank]
        rank += 1
    return rank


def matrix_rank(bits):
    N = bits.size // 1024
    if N < 38:
        raise ValueError("sequence too short")
    words = np.packbits(bits[:N * 1024].reshape(N * 32, 32), axis=1).view(">u4").reshape(N, 32).astype(np.int64)
    ranks = np.array([_gf2_rank([int(w) for w in m]) for m in words])
    f32, f31 = int((ranks == 32).sum()), int((ranks == 31).sum()); f30 = N - f32 - f31
    p32, p31, p30 = 0.2888, 0.5776, 0.1336
    chi = (f32 - p32 * N) ** 2 / (p32 * N) + (f31 - p31 * N) ** 2 / (p31 * N) + (f30 - p30 * N) ** 2 / (p30 * N)
    return [math.exp(-chi / 2.0)]


def dft(bits):
    n = bits.size
    x = 2.0 * bits.astype(np.float64) - 1.0
    mod = np.abs(np.fft.rfft(x))[:n // 2]
    T = math.sqrt(math.log(1 / 0.05) * n)
    N0 = 0.95 * n / 2.0
    N1 = float((mod < T).sum())
    d = (N1 - N0) / math.sqrt(n * 0.95 * 0.05 / 4.0)
    return [math.erfc(abs(d) / math.sqrt(2.0))]


def _pattern_counts(bits, m):
    if m == 0:
        return np.array([bits.size], dtype=np.int64)
    n = bits.size
    ext = np.concatenate([bits, bits[:m - 1]]).astype(np.int64)
    val = np.zeros(n, dtype=np.int64)
    for j in range(m):
        val = (val << 1) | ext[j:j + n]
    return np.bincount(val, minlength=1 << m)


def serial(bits, m=16):
    n = bits.size
    def psi(mm):
        if mm <= 0:
            return 0.0
        c = _pattern_counts(bits, mm).astype(np.float64)
        return (2.0 ** mm / n) * float((c * c).sum()) - n
    p0, p1, p2 = psi(m), psi(m - 1), psi(m - 2)
    d1, d2 = p0 - p1, p0 - 2 * p1 + p2
    return [float(special.gammaincc(2.0 ** (m - 2), d1 / 2.0)), float(special.gammaincc(2.0 ** (m - 3), d2 / 2.0))]


def approximate_entropy(bits, m=10):
    n = bits.size
    def phi(mm):
        c = _pattern_counts(bits, mm).astype(np.float64) / n
        c = c[c > 0]
        return float((c * np.log(c)).sum())
    ap = phi(m) - phi(m + 1)
    chi = 2.0 * n * (math.log(2) - ap)
    return [float(special.gammaincc(2.0 ** (m - 1), chi / 2.0))]


def cumulative_sums(bits):
    n = bits.size
    x = 2 * bits.astype(np.int64) - 1
    out = []
    for seq in (x, x[::-1]):
        z = int(np.abs(np.cumsum(seq)).max())
        if z == 0:
            out.append(1.0); continue
        phi = sps.norm.cdf
        k1 = np.arange(int(math.floor((-n / z + 1) / 4)), int(math.floor((n / z - 1) / 4)) + 1)
        k2 = np.arange(int(math.floor((-n / z - 3) / 4)), int(math.floor((n / z - 1) / 4)) + 1)
        s1 = (phi((4 * k1 + 1) * z / math.sqrt(n)) - phi((4 * k1 - 1) * z / math.sqrt(n))).sum()
        s2 = (phi((4 * k2 + 3) * z / math.sqrt(n)) - phi((4 * k2 + 1) * z / math.sqrt(n))).sum()
        out.append(float(1.0 - s1 + s2))
    return out


TESTS = {"Frequency": frequency, "BlockFrequency": block_frequency, "Runs": runs, "LongestRun": longest_run,
         "Rank": matrix_rank, "DFT": dft, "Serial": serial, "ApproximateEntropy": approximate_entropy,
         "CumulativeSums": cumulative_sums}


def run_all(bits: np.ndarray) -> dict[str, list[float]]:
    return {k: f(bits) for k, f in TESTS.items()}


def assess(pvals: list[float], alpha: float = 0.01) -> dict:
    """Proportion of passing sequences with the NIST acceptance range, and p-value uniformity."""
    p = np.asarray(pvals); s = p.size
    prop = float((p >= alpha).mean())
    ph = 1 - alpha
    half = 3 * math.sqrt(ph * (1 - ph) / s)
    hist = np.histogram(p, bins=10, range=(0, 1))[0]
    chi = float(((hist - s / 10.0) ** 2 / (s / 10.0)).sum())
    pt = float(special.gammaincc(9 / 2.0, chi / 2.0))
    return dict(sequences=s, proportion=prop, lo=ph - half, hi=min(1.0, ph + half), proportion_ok=(ph - half) <= prop <= 1.0,
                uniformity_p=pt, uniformity_ok=pt >= 0.0001)
