"""Exact stored-entry counts for an index, without building it (E1 at large n).

Every stored entry has a fixed size (59 bytes in I2, 50 in I1: spec 6.3), and the number of
entries depends only on n and x for I2, and on the set of distinct values for I1. So index
size can be counted exactly at any n. tests/test_bench.py checks these counts against real
builds.
"""

from __future__ import annotations

from collections.abc import Iterable

import numpy as np
import numpy.typing as npt

I2_ENTRY_BYTES = 16 + 27 + 16
I1_ENTRY_BYTES = 16 + 18 + 16


def _padded(real: npt.NDArray[np.int64], x: int) -> npt.NDArray[np.int64]:
    """x^ceil(log_x l) for each non-empty list length l; 0 for empty lists (spec 6.5)."""
    padded = np.where(real > 0, 1, 0).astype(np.int64)
    while True:
        short = (padded > 0) & (padded < real)
        if not short.any():
            return padded
        padded[short] *= x


def _node_counts(present: npt.NDArray[np.int64], big_m: int) -> Iterable[npt.NDArray[np.int64]]:
    """For each TDAG level, the number of present positions under each node (spec 6.1)."""
    prefix = np.concatenate(([0], np.cumsum(present)))
    yield present.astype(np.int64)  # leaves
    k = 1
    while (1 << k) <= big_m:
        size, step = 1 << k, 1 << (k - 1)
        starts = np.arange(0, big_m - size + 1, step)
        yield prefix[starts + size] - prefix[starts]
        k += 1


def i2_entries(n: int, x: int) -> int:
    """Stored I2 entries of a batch index over n tuples (spec 6.4, 6.5)."""
    if n < 1:
        raise ValueError("n must be at least 1")
    m2 = 1 << max(1, (n - 1).bit_length())
    present = np.zeros(m2, dtype=np.int64)
    present[:n] = 1
    return int(sum(_padded(c, x).sum() for c in _node_counts(present, m2)))


def i1_entries(values: Iterable[int], big_m: int, x: int) -> int:
    """Stored I1 entries (remote mode) for an index whose tuples take these values."""
    present = np.zeros(big_m, dtype=np.int64)
    for v in set(values):
        present[v] = 1
    return int(sum(_padded(c, x).sum() for c in _node_counts(present, big_m)))
