"""Software bottleneck link: FIFO queue with tail drop, serialisation at `rate_bps`, propagation delay with Gaussian
jitter, Bernoulli or Gilbert-Elliott loss.  Driven by the *actual* packet sizes the codec produced.  It is a model of a
link, not a measurement of one; the netns/netem path (scripts/netns_*.sh) is the measured alternative."""
from __future__ import annotations
import numpy as np


def simulate_link(sizes, send_times, rate_bps=20e6, delay_s=0.020, jitter_s=0.004, loss=0.0, queue_bytes=256 * 1024,
                  rng: np.random.Generator | None = None, burst: tuple[float, float] | None = None):
    """Returns (delivered[bool], arrival[float]).  sizes: bytes per packet (on-wire incl. headers, caller adds IP/UDP 28 B).
    burst=(p_gb, p_bg): Gilbert-Elliott with loss prob `loss` in the bad state and 0 in the good state."""
    rng = rng or np.random.default_rng(0)
    n = len(sizes)
    delivered = np.zeros(n, bool)
    arrival = np.full(n, np.nan)
    busy_until = 0.0
    queued = []   # (departure_time, size)
    qbytes = 0
    bad = False
    for i in range(n):
        t = send_times[i]
        while queued and queued[0][0] <= t:
            qbytes -= queued.pop(0)[1]
        if burst is not None:
            bad = (rng.random() < burst[0]) if not bad else (rng.random() >= burst[1])
            lost = bad and rng.random() < loss
        else:
            lost = rng.random() < loss
        if qbytes + sizes[i] > queue_bytes:
            continue
        start = max(t, busy_until)
        dep = start + sizes[i] * 8.0 / rate_bps
        busy_until = dep
        queued.append((dep, sizes[i])); qbytes += sizes[i]
        if lost:
            continue
        arrival[i] = dep + max(0.0, delay_s + rng.normal(0.0, jitter_s))
        delivered[i] = True
    return delivered, arrival
