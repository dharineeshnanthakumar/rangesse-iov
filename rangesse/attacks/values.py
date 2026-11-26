"""A2: value reconstruction (A §4) by quantile matching on A1's recovered orders.

Estimators (SPEC-QUESTION 85, 86):

- ``interval`` (main): on the hybrid order, each record's estimate is the mean of the prior's
  quantiles over the ranks it may take: the span of its enclosing P-node block, or its single
  position where the tree fixes it.
- ``naive``: plain quantile matching on the hybrid order: rank i of n gets the prior's quantile
  at (i + 0.5) / n.
- ``spectral``: plain quantile matching on the pure spectral order.

In all three, a record no query fetched gets the prior median: there is no evidence of where it
belongs.

The order is known only up to reflection, so estimates are given for both. Two attacker rules
choose one (SPEC-QUESTION 86); the oracle orientation is chosen only at scoring, with ground
truth, as an upper bound:

- ``workload_fit`` (main): for each orientation, the expected touch count of each record under
  the known workload shape (the touch profile at its estimated speed) is compared with the
  observed touch counts by Spearman correlation, and the better-fitting orientation is taken.
- ``naive_rule``: the end of the order queries touch more often is the high-speed end (the two
  halves' total touches compared).
"""

from __future__ import annotations

import bisect
import warnings
from collections.abc import Sequence
from dataclasses import dataclass, field

import numpy as np
from scipy.stats import spearmanr

from rangesse.attacks.order import A1Result, IndexOrder
from rangesse.attacks.prior import A2Prior

ESTIMATORS = ("interval", "naive", "spectral")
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


def interval_estimates(
    order: Sequence[str], spans: dict[str, tuple[int, int]], table: Sequence[float]
) -> list[float]:
    """For each record of ``order``, the mean of the rank quantiles over its span."""
    n = len(order)
    q = np.array(matched_estimates(n, table))
    prefix = np.concatenate([[0.0], np.cumsum(q)])
    out = []
    for i, r in enumerate(order):
        lo, hi = spans.get(r, (i, i))
        out.append(float((prefix[hi + 1] - prefix[lo]) / (hi - lo + 1)))
    return out


def high_end_first(order: Sequence[str], touches: dict[str, int]) -> bool:
    """The naive rule: True when the first half of the order is touched more often than the
    second (so the high-speed end is at the start)."""
    half = len(order) // 2
    first = sum(touches.get(r, 0) for r in order[:half])
    second = sum(touches.get(r, 0) for r in order[len(order) - half :])
    return first > second


def workload_fit_reverse(
    forward: Sequence[float],
    backward: Sequence[float],
    order: Sequence[str],
    touches: dict[str, int],
    profile: Sequence[float],
) -> bool:
    """The workload-fit rule: True when the reversed orientation's expected touches correlate
    better with the observed ones. No touches, or no difference: keep the order as given."""
    observed = [touches.get(r, 0) for r in order]
    if not any(observed):
        return False
    m = len(profile)

    def expected(est: Sequence[float]) -> list[float]:
        return [profile[min(m - 1, max(0, round(e)))] for e in est]

    def fit(est: Sequence[float]) -> float:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # a constant side: NaN, handled below
            rho = spearmanr(expected(est), observed).statistic
        return -2.0 if rho != rho else float(rho)  # NaN (a constant side): worst fit

    return fit(backward) > fit(forward)


def prior_median(table: Sequence[float]) -> float:
    return quantile(table, 0.5)


def prior_speeding_rate(table: Sequence[float], threshold: int = SPEEDING_KMH) -> float:
    """Share of the prior at or above the threshold."""
    return (len(table) - bisect.bisect_left(list(table), threshold)) / len(table)


@dataclass
class IndexEstimate:
    index_id: str
    order: list[str]  # the recovered order, as A1 gave it
    forward: list[float]  # estimate of each rid of ``order``, the order as given
    backward: list[float]  # the same, the order reflected
    reverse_fit: bool  # the workload-fit rule's guess: reflect
    reverse_naive: bool  # the naive rule's guess
    touches: dict[str, int]  # rid -> sets containing it (0 or absent: never fetched)
    sets: int


@dataclass
class A2Result:
    prior: A2Prior
    estimator: str
    checkpoints: dict[int, list[IndexEstimate]] = field(default_factory=dict)


def _both_ways(
    o: IndexOrder, estimator: str, table: Sequence[float]
) -> tuple[list[str], list[float], list[float]]:
    if estimator == "spectral":
        order = o.spectral
    elif estimator in ("interval", "naive"):
        order = o.hybrid
    else:
        raise ValueError(f"unknown estimator {estimator!r}")
    n = len(order)
    if estimator == "interval":
        forward = interval_estimates(order, o.hybrid_span, table)
        mirrored = {r: (n - 1 - hi, n - 1 - lo) for r, (lo, hi) in o.hybrid_span.items()}
        backward = interval_estimates(order[::-1], mirrored, table)[::-1]
    else:
        forward = matched_estimates(n, table)
        backward = forward[::-1]
    median = prior_median(table)
    for i, r in enumerate(order):
        if not o.touches.get(r):
            forward[i] = backward[i] = median  # SPEC-QUESTION: 85  no evidence: the median
    return list(order), forward, backward


def run_a2(a1: A1Result, prior: A2Prior, estimator: str = "interval") -> A2Result:
    """Estimate every record's speed in every index A1 ordered, at every checkpoint."""
    table = prior.speed_quantiles
    result = A2Result(prior, estimator)
    for q, orders in sorted(a1.checkpoints.items()):
        out = []
        for o in orders:
            order, forward, backward = _both_ways(o, estimator, table)
            out.append(
                IndexEstimate(
                    index_id=o.index_id,
                    order=order,
                    forward=forward,
                    backward=backward,
                    reverse_fit=workload_fit_reverse(
                        forward, backward, order, o.touches, prior.workload_touch_profile
                    ),
                    reverse_naive=high_end_first(order, o.touches),
                    touches=dict(o.touches),
                    sets=o.sets,
                )
            )
        result.checkpoints[q] = out
    return result
