"""A3: per-vehicle inference (A §5, SPEC-QUESTION 70, 95-97): was a target vehicle V, known
to have been in area R during window W, speeding?

The attacker is given (worst case) every index that held R's records for W at any time up to
its decision, including indexes later consolidated away (SPEC-QUESTION 97). It reads only its
cloud view (the queries' fetch sets, the uploads and their times) and the public prior.

1. Speeding queries. A query is a speeding query for V's limit when, in the indexes of at least
   ``MIN_ORDERED`` records, its fetch sets are anchored at the high-speed end (the index's most
   fetched record, ties broken by A1's order oriented by A2's workload-fit rule), in most of
   them, and
   its anchored-set size ranks it at or above V's limit among the workload's thresholds
   ("speed >= x", nested anchored sets, SPEC-QUESTION 91). The class is the query's, so it
   applies to every index the query fetched from, small ones included.
2. Each index's own evidence. For index i, the records in V's window are those whose upload
   the cloud logged within [W start, W end + lag] (lag: the public batching delay plus two
   report intervals); n_i of them, c_i of which a speeding query fetched. With
   m_i = min(m, n_i), m = V's expected records in W (presence / report interval),
   P_i = 1 - C(n_i - c_i, m_i) / C(n_i, m_i).
3. Combined over V's candidate indexes by presence overlap: P = sum n_i P_i / sum n_i over the
   indexes with n_i > 0 (the prior's baseline when none has).
4. Guess "speeding" when P > 0.5.

No confident negatives (SPEC-QUESTION 96): under local I1 mode a query never searches an index
with nothing in range, so no search returns empty, and with past windows an empty fetch is
unsound evidence.

The baseline, with the same prior knowledge: P(speeding | V's road type, m), fitted on the
public calibration simulation (SPEC-QUESTION 95).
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

MIN_ORDERED = 5  # records an index needs for its order to classify queries
# The fitted baseline's bins of m, V's expected records in W (SPEC-QUESTION 95): lower edges,
# the last bin open
M_BINS = (1, 3, 6, 10, 15, 20, 30, 45)


def m_bin(m: int) -> int:
    return max(k for k, lo in enumerate(M_BINS) if m >= lo) if m >= 1 else 0


@dataclass(frozen=True)
class A3Decision:
    area: str
    probability: float
    guess: bool
    indexes_known: int  # given indexes with records in V's window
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


def baseline_probability(p: A3Prior, m: int) -> float:
    table = p.speeding_by_m
    return table[m_bin(m)] if table else 1.0 - (1.0 - p.road_speeding_rate) ** m


class _Evidence:
    """What the attacker reads once from its view, for every target."""

    def __init__(self, view: CloudView, a1: A1Result, prior: A3Prior) -> None:
        own = a1.ownership
        last = max(a1.checkpoints) if a1.checkpoints else None
        orders: dict[str, IndexOrder] = dict(a1.final)
        if last is not None:
            orders.update({o.index_id: o for o in a1.checkpoints[last]})
        # The high-speed end of each index: its most fetched record (a threshold query
        # "speed >= x" fetches every record at or over x, so the fastest record is in every
        # threshold set below it), ties broken by the end of A1's order that A2's workload-fit
        # rule calls high (SPEC-QUESTION 97: A1's orientation alone is right too rarely)
        table, profile = prior.speed_quantiles, prior.workload_touch_profile
        self.top: dict[str, str] = {}
        for i, o in orders.items():
            if not o.hybrid or len(o.hybrid) < MIN_ORDERED:
                continue
            n = len(o.hybrid)
            forward = interval_estimates(o.hybrid, o.hybrid_span, table)
            mirrored = {r: (n - 1 - hi, n - 1 - lo) for r, (lo, hi) in o.hybrid_span.items()}
            backward = interval_estimates(o.hybrid[::-1], mirrored, table)[::-1]
            reverse = workload_fit_reverse(forward, backward, o.hybrid, o.touches, profile)
            rank = {r: k for k, r in enumerate(o.hybrid[::-1] if reverse else o.hybrid)}
            self.top[i] = max(o.hybrid, key=lambda r: (o.touches.get(r, 0), rank[r]))
        # Each index's distinct anchored set sizes, largest first (nested threshold sets)
        self.parts: list[dict[str, frozenset[str]]] = []
        anchored: dict[str, set[int]] = {}
        for q in view.queries:
            parts = split_fetch(q.fetched_rids, q.index_ids, own)
            self.parts.append(parts)
            for i, s in parts.items():
                if self.top.get(i) in s:
                    anchored.setdefault(i, set()).add(len(s))
        self.sizes = {i: sorted(v, reverse=True) for i, v in anchored.items()}
        # Each query's rank among the thresholds: the median over the ordered indexes where it
        # is anchored, when it is anchored in most of the ordered indexes it fetched from
        self.rank: list[int | None] = []
        for parts in self.parts:
            ordered = [i for i in parts if i in self.top]
            hits = [i for i in ordered if self.top[i] in parts[i]]
            if not ordered or 2 * len(hits) <= len(ordered):
                self.rank.append(None)
                continue
            ranks = sorted(self.sizes[i].index(len(parts[i])) for i in hits)
            self.rank.append(ranks[len(ranks) // 2])
        # Upload time of each rid (the cloud's log), and each index's rids
        self.uploaded: dict[str, float] = {}
        for e in view.events:
            if e.call == "put_payloads":
                for r in e.rids:
                    self.uploaded.setdefault(r, e.time)
        self.owner = own.owner
        lag = float(view.public_parameters.get("delta_s", 60.0) or 60.0)
        self.lag = lag

    def flagged(self, limit: int, thresholds: Sequence[int]) -> dict[str, set[str]]:
        """Per index, the rids some speeding query for this limit fetched."""
        need = sum(1 for x in sorted(thresholds) if x < limit) if thresholds else 0
        out: dict[str, set[str]] = {}
        for parts, rank in zip(self.parts, self.rank, strict=True):
            if rank is None or rank < need:
                continue
            for i, s in parts.items():
                out.setdefault(i, set()).update(s)
        return out


def run_a3(view: CloudView, a1: A1Result, priors: Sequence[A3Prior]) -> list[A3Decision]:
    """One decision per target. ``a1`` is A1 run on the same view (attack output), with
    ``final_min_records`` so that consolidated indexes keep their orders."""
    if not priors:
        return []
    ev = _Evidence(view, a1, priors[0])
    cache: dict[tuple[int, tuple[int, ...]], dict[str, set[str]]] = {}
    out = []
    for p in priors:
        m = max(1, round(p.presence_s / p.report_interval_s))
        baseline = baseline_probability(p, m)
        key = (p.speeding_kmh, tuple(p.workload_thresholds))
        if key not in cache:
            cache[key] = ev.flagged(*key)
        flagged = cache[key]
        hi = p.window_end_s + ev.lag + 2 * p.report_interval_s
        weight = total = 0.0
        known = n_all = c_all = 0
        for i in p.index_ids or ():
            window = {
                r for r in ev.owner.get(i, ())
                if p.window_start_s <= ev.uploaded.get(r, -1.0) <= hi
            }  # fmt: skip
            if not window:
                continue
            c = len(window & flagged.get(i, set()))
            n = len(window)
            known += 1
            n_all += n
            c_all += c
            weight += n
            total += n * hypergeometric_any(n, c, min(m, n))
        prob = total / weight if weight else baseline
        out.append(A3Decision(p.area, prob, prob > 0.5, known, n_all, c_all, m, baseline))
    return out
