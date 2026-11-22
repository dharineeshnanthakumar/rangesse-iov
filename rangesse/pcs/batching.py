"""Per-region batching (P2 §7.3 as amended by SPEC-QUESTION 47 and 56).

A prefix of a region's staging buffer qualifies if it holds at least n_min tuples from at
least k_min distinct vids (a tombstone counts as its record's vid). The chunk is the oldest
min(B_max, all) tuples, extended to the shortest qualifying prefix when that is longer; B_max
is a soft cap. A region builds its chunk when the chunk qualifies and either Delta has passed
since the region's last build (since its first staged tuple, if it never built) or the buffer
holds at least B_max tuples. A forced build (admin force_batch, Phase 1 build_batch) skips only
the timing condition (SPEC-QUESTION 58). This module is the only place that decides whether a
region may build, so every path enforces n_min and k_min (P2 §12).
"""

from __future__ import annotations

import threading
from collections.abc import Sequence
from typing import NamedTuple

from rangesse.config import Config


class Decision(NamedTuple):
    chunk: int | None  # tuples to build, oldest first; None if nothing may be built
    overflow: bool  # the buffer holds B_max or more and no prefix qualifies


def qualifies(vids: Sequence[bytes], n_min: int, k_min: int) -> bool:
    return len(vids) >= n_min and len(set(vids)) >= k_min


def shortest_qualifying(vids: Sequence[bytes], n_min: int, k_min: int) -> int | None:
    """Length of the shortest qualifying prefix, or None."""
    seen: set[bytes] = set()
    for i, vid in enumerate(vids, start=1):
        seen.add(vid)
        if i >= n_min and len(seen) >= k_min:
            return i
    return None


def chunk_length(vids: Sequence[bytes], cfg: Config) -> int | None:
    """The chunk of SPEC-QUESTION 56, or None if no prefix qualifies."""
    base = min(cfg.b_max, len(vids))
    if base > 0 and qualifies(vids[:base], cfg.n_min, cfg.k_min):
        return base
    # Qualification only grows with the prefix, so a qualifying one is longer than base
    return shortest_qualifying(vids, cfg.n_min, cfg.k_min)


def decide(vids: Sequence[bytes], cfg: Config, delta_passed: bool, force: bool) -> Decision:
    """Whether a region with this staging buffer builds now, and how many tuples."""
    chunk = chunk_length(vids, cfg)
    full = len(vids) >= cfg.b_max
    if chunk is None:
        return Decision(None, full)
    # SPEC-QUESTION: 58  force skips the timing condition only; the chunk must qualify
    if force or delta_passed or full:
        return Decision(chunk, False)
    return Decision(None, False)


class RegionTimers:
    """When each region last built, or first staged a tuple (monotonic seconds).

    SPEC-QUESTION: 61  The PCS persists each region's last build and seeds these timers from
    it at startup, so Delta since the last build survives a restart. The first-staged time of
    a region that never built is kept in memory only: after a restart it starts again, so
    such a region's first build can come up to Delta late, never early.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last_build: dict[int, float] = {}
        self._first_staged: dict[int, float] = {}

    def staged(self, region_id: int, now: float) -> None:
        with self._lock:
            if region_id not in self._last_build:
                self._first_staged.setdefault(region_id, now)

    def built(self, region_id: int, now: float) -> None:
        with self._lock:
            self._last_build[region_id] = now
            self._first_staged.pop(region_id, None)

    def delta_passed(self, region_id: int, now: float, delta_s: float) -> bool:
        with self._lock:
            ref = self._last_build.get(region_id, self._first_staged.get(region_id))
            if ref is None:  # first sight of this region since start
                self._first_staged[region_id] = now
                return False
            return now - ref >= delta_s
