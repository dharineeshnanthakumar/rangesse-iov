"""Query workloads. Attack success depends on the query distribution, so every experiment
records the workload it used (``Workload.meta()``).

- ``uniform``: every range [lo, hi] with 0 <= lo <= hi < m equally likely (rejection sampling
  over ordered pairs).
- ``fixed_width``: ranges of exactly R values, lo uniform over [0, m - R].
- ``realistic``: threshold queries ("speed >= t", i.e. [t, m - 1]) and short bands
  [limit - band, limit + band] around speed limits, drawn uniformly from that set.
"""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import numpy as np


@dataclass(frozen=True)
class Query:
    lo: int
    hi: int
    t1: int | None = None
    t2: int | None = None


@dataclass(frozen=True)
class Workload:
    name: str
    queries: tuple[Query, ...]
    params: dict[str, Any] = field(default_factory=dict)

    def meta(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "count": len(self.queries),
            "distinct": len({(q.lo, q.hi) for q in self.queries}),
            **self.params,
        }

    def with_windows(self, windows: Sequence[tuple[int, int]], seed: int) -> Workload:
        """Each query gets a time window drawn uniformly from windows."""
        gen = np.random.default_rng(seed)
        picks = gen.integers(0, len(windows), size=len(self.queries))
        queries = tuple(
            Query(q.lo, q.hi, windows[i][0], windows[i][1])
            for q, i in zip(self.queries, picks, strict=True)
        )
        return Workload(
            self.name, queries, {**self.params, "windows": len(windows), "window_seed": seed}
        )


def _seed(seed: int | None) -> int:
    return secrets.randbits(32) if seed is None else seed


def uniform(count: int, m: int = 256, seed: int | None = None) -> Workload:
    seed = _seed(seed)
    gen = np.random.default_rng(seed)
    queries: list[Query] = []
    while len(queries) < count:
        lo, hi = (int(v) for v in gen.integers(0, m, size=2))
        if lo <= hi:  # accepting only ordered pairs makes every range equally likely
            queries.append(Query(lo, hi))
    return Workload("uniform", tuple(queries), {"m": m, "seed": seed})


def fixed_width(r: int, count: int, m: int = 256, seed: int | None = None) -> Workload:
    if not 1 <= r <= m:
        raise ValueError("R must be in [1, m]")
    seed = _seed(seed)
    gen = np.random.default_rng(seed)
    starts = gen.integers(0, m - r + 1, size=count)
    queries = tuple(Query(int(lo), int(lo) + r - 1) for lo in starts)
    return Workload(f"fixed_width_{r}", queries, {"R": r, "m": m, "seed": seed})


def realistic(
    count: int,
    m: int = 256,
    thresholds: Sequence[int] = (100, 110, 120),
    limits: Sequence[int] = (30, 50, 80, 100, 120),
    band: int = 5,
    seed: int | None = None,
) -> Workload:
    seed = _seed(seed)
    gen = np.random.default_rng(seed)
    menu = [Query(t, m - 1) for t in thresholds if 0 <= t < m]
    menu += [Query(max(0, lim - band), min(m - 1, lim + band)) for lim in limits]
    picks = gen.integers(0, len(menu), size=count)
    queries = tuple(menu[int(i)] for i in picks)
    params = {
        "m": m,
        "thresholds": list(thresholds),
        "limits": list(limits),
        "band": band,
        "menu": [[q.lo, q.hi] for q in menu],
        "seed": seed,
    }
    return Workload("realistic", queries, params)
