"""A2: value reconstruction (A §4) by quantile matching on A1's recovered orders.

In an index of n records, the record at rank i gets the prior's quantile at (i + 0.5) / n.
The order is A1's hybrid order (PQ-tree constraints, free choices by spectral position,
SPEC-QUESTION 82 and 84) or its pure spectral order.

The order is known only up to reflection. The attack reports estimates for the order as given
and, separately, its own guess of the orientation (the attacker's heuristic): with threshold
queries for speeding common (the stated workload knowledge), the end of the order that queries
touch more often is the high-speed end. It compares the total touches of the order's two halves,
and reverses the order when the first half has more. The oracle orientation is chosen at
scoring time, with ground truth, and is an upper bound.
"""

from __future__ import annotations

import bisect
from collections.abc import Sequence
from dataclasses import dataclass, field

from rangesse.attacks.order import A1Result, IndexOrder
from rangesse.attacks.prior import A2Prior

ORDERS = ("hybrid", "spectral")
SPEEDING_KMH = 100  # A §4: "speed >= 100 km/h"


def quantile(table: Sequence[float], u: float) -> float:
    """The prior's quantile at u in [0, 1], interpolating its table (entry j sits at
    (j + 0.5) / len)."""
    k = len(table)
    pos = u * k - 0.5
    if pos <= 0:
        return float(table[0])
    if pos >= k - 1:
        return float(table[-1])
    j = int(pos)
    frac = pos - j
    return float(table[j] * (1 - frac) + table[j + 1] * frac)


def matched_estimates(n: int, table: Sequence[float]) -> list[float]:
    """Estimates for ranks 0..n-1, low to high."""
    return [quantile(table, (i + 0.5) / n) for i in range(n)]


def high_end_first(order: Sequence[str], touches: dict[str, int]) -> bool:
    """The heuristic: True when the first half of the order is touched more often than the
    second (so the high-speed end is at the start)."""
    half = len(order) // 2
    first = sum(touches.get(r, 0) for r in order[:half])
    second = sum(touches.get(r, 0) for r in order[len(order) - half :])
    return first > second


def prior_median(table: Sequence[float]) -> float:
    return quantile(table, 0.5)


def prior_speeding_rate(table: Sequence[float], threshold: int = SPEEDING_KMH) -> float:
    """Share of the prior at or above the threshold."""
    return (len(table) - bisect.bisect_left(list(table), threshold)) / len(table)


@dataclass
class IndexEstimate:
    index_id: str
    order: list[str]  # the recovered order, as A1 gave it
    estimates: list[float]  # for each rid of ``order``, low to high along the order
    reverse: bool  # the heuristic's guess: the high end is at the start, so reverse
    sets: int  # how many fetch sets the index had (0: the order carries no information)


@dataclass
class A2Result:
    prior: A2Prior
    order_kind: str
    checkpoints: dict[int, list[IndexEstimate]] = field(default_factory=dict)


def _order_of(o: IndexOrder, kind: str) -> list[str]:
    if kind == "hybrid":
        return o.hybrid
    if kind == "spectral":
        return o.spectral
    raise ValueError(f"unknown order {kind!r}")


def run_a2(a1: A1Result, prior: A2Prior, order_kind: str = "hybrid") -> A2Result:
    """Quantile-match every index A1 ordered, at every checkpoint."""
    result = A2Result(prior, order_kind)
    for q, orders in sorted(a1.checkpoints.items()):
        out = []
        for o in orders:
            order = _order_of(o, order_kind)
            out.append(
                IndexEstimate(
                    index_id=o.index_id,
                    order=list(order),
                    estimates=matched_estimates(len(order), prior.speed_quantiles),
                    reverse=high_end_first(order, o.touches),
                    sets=o.sets,
                )
            )
        result.checkpoints[q] = out
    return result
