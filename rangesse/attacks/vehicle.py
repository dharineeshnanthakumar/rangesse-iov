"""A3: per-vehicle inference (A §5, v0.1.1 rule, SPEC-QUESTION 70): was a target vehicle V,
known to have been in area R during window W, speeding?

For each index the attacker is told holds R's records for W (the worst-case knowledge), it
takes A1's hybrid order at the last query it saw, oriented by A2's workload-fit rule, so the
last record is the high-speed end. A fetch set is anchored at the high end when it holds that
record (SPEC-QUESTION 89).

1. Confident negative (formerly "certain negative"; it is exact only without past windows,
   SPEC-QUESTION 89). A query is a speeding query when one of its fetch sets, in any index, is
   anchored at the high end. If such a query searched V's index and fetched nothing from it,
   P(V speeding) = 0.
2. Otherwise, c (the records over V's road limit in V's indexes) comes from each index's
   anchored sets (SPEC-QUESTION 91): the workload's threshold queries ("speed >= x", known from
   its shape) give nested anchored sets, so the distinct anchored set sizes, largest first, are
   matched to the thresholds, lowest first, and c is the size matched to V's limit (the last
   size when there are fewer sizes than thresholds; the largest when the workload has no
   thresholds). Summed over V's indexes; n is their records. With m = V's expected records in W
   (its presence / the public report interval, at least one),
   P = 1 - C(n - c, m) / C(n, m): the chance that one of V's m records is among the c.
3. Guess "speeding" when P > 0.5; P is the score.

The no-leakage baseline, with the same prior knowledge: each of V's m records is over its
limit with the public rate p for V's road type, so P = 1 - (1 - p) ** m.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass

from rangesse.attacks.order import A1Result, IndexOrder
from rangesse.attacks.ownership import split_fetch
from rangesse.attacks.prior import A3Prior
from rangesse.attacks.values import interval_estimates, workload_fit_reverse
from rangesse.attacks.views import CloudView


@dataclass(frozen=True)
class A3Decision:
    area: str
    probability: float
    guess: bool
    confident_negative: bool
    indexes_known: int  # how many of the given indexes the attacker had an order for
    n: int
    c: int
    m: int
    baseline_probability: float


def _log_comb(n: int, k: int) -> float:
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)


def hypergeometric_any(n: int, c: int, m: int) -> float:
    """P(at least one of m records drawn from n is among c marked ones)."""
    if c <= 0 or m <= 0 or n <= 0:
        return 0.0
    m = min(m, n)
    if n - c < m:
        return 1.0
    return 1.0 - math.exp(_log_comb(n - c, m) - _log_comb(n, m))


class _Evidence:
    """What the attacker reads once from its view, for every target."""

    def __init__(self, view: CloudView, a1: A1Result, prior: A3Prior) -> None:
        last = max(a1.checkpoints) if a1.checkpoints else None
        self.orders: dict[str, IndexOrder] = (
            {o.index_id: o for o in a1.checkpoints[last]} if last is not None else {}
        )
        self.top: dict[str, str] = {}
        table, profile = prior.speed_quantiles, prior.workload_touch_profile
        for i, o in self.orders.items():
            if not o.hybrid:
                continue
            n = len(o.hybrid)
            forward = interval_estimates(o.hybrid, o.hybrid_span, table)
            mirrored = {r: (n - 1 - hi, n - 1 - lo) for r, (lo, hi) in o.hybrid_span.items()}
            backward = interval_estimates(o.hybrid[::-1], mirrored, table)[::-1]
            reverse = workload_fit_reverse(forward, backward, o.hybrid, o.touches, profile)
            self.top[i] = o.hybrid[0] if reverse else o.hybrid[-1]
        own = a1.ownership
        self.sets: dict[str, list[frozenset[str]]] = {}
        self.empty: dict[str, int] = {}  # index -> speeding queries that fetched nothing from it
        for q in view.queries:
            parts = split_fetch(q.fetched_rids, q.index_ids, own)
            for i, s in parts.items():
                self.sets.setdefault(i, []).append(s)
            speeding = any(self.top.get(i) in s for i, s in parts.items())
            if speeding:
                for i in q.index_ids:
                    if i not in parts:
                        self.empty[i] = self.empty.get(i, 0) + 1
        self.size = {i: len(rids) for i, rids in own.owner.items()}

    def c_of(self, index_id: str, limit: int, thresholds: Sequence[int]) -> int:
        top = self.top.get(index_id)
        sizes = sorted({len(s) for s in self.sets.get(index_id, []) if top in s}, reverse=True)
        if not sizes:
            return 0
        rank = sum(1 for x in sorted(thresholds) if x < limit) if thresholds else 0
        return min(sizes[min(rank, len(sizes) - 1)], self.size.get(index_id, 0))


def run_a3(view: CloudView, a1: A1Result, priors: Sequence[A3Prior]) -> list[A3Decision]:
    """One decision per target. ``a1`` is A1 run on the same view (attack output)."""
    if not priors:
        return []
    evidence = _Evidence(view, a1, priors[0])
    out = []
    for p in priors:
        m = max(1, round(p.presence_s / p.report_interval_s))
        baseline = 1.0 - (1.0 - p.road_speeding_rate) ** m
        known = [i for i in (p.index_ids or ()) if i in evidence.size]
        confident = any(evidence.empty.get(i, 0) > 0 for i in known)
        n = sum(evidence.size[i] for i in known)
        c = sum(evidence.c_of(i, p.speeding_kmh, p.workload_thresholds) for i in known)
        if confident:
            prob = 0.0
        elif not known:
            prob = baseline  # no index to read: no evidence beyond the prior
        else:
            prob = hypergeometric_any(n, c, m)
        out.append(A3Decision(p.area, prob, prob > 0.5, confident, len(known), n, c, m, baseline))
    return out
