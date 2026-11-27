"""A3's target sampler: scoring side (A §5, SPEC-QUESTION 71).

It needs ground truth to choose realistic targets (a vehicle really was in an area), so it lives
with scoring. What it gives the attack is exactly an ``A3Prior``: an opaque area name, the
window, the vehicle's presence in the area during it, the public parameters, the speed prior and
workload profile, and in the worst-case setting the indexes holding the area's records for the
window. The answer (speeding or not), the vehicle and the region stay in the ``Target`` beside
it, for scoring only.
"""

from __future__ import annotations

import bisect
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import numpy as np

from rangesse.attacks.prior import A2Prior, A3Prior
from rangesse.attacks.score import Truth

WINDOW_S = 300.0  # A §5: W is 5 minutes containing V's visit
SPEEDING_KMH = 100  # the "rare speeding" variant's definition (#87)
LIMITS = {"urban": 50, "highway": 100}  # posted limits (SPEC-QUESTION 88)


def is_speeding(speed: int, road: str, definition: str) -> bool:
    """Main definition ("limit"): over the posted limit of the record's road. "rare": the
    original >= 100 km/h."""
    if definition == "rare":
        return speed >= SPEEDING_KMH
    return speed > LIMITS[road]


@dataclass(frozen=True)
class Target:
    prior: A3Prior  # what the attack receives
    speeding: bool  # scoring only from here on
    vid: str
    region: int
    area_class: str  # quiet or busy


@dataclass(frozen=True)
class Visit:
    vid: str
    region: int
    start_s: float
    end_s: float


def _visits(truth: Truth, interval_s: float) -> list[Visit]:
    """Each vehicle's runs of consecutive records forwarded into one region."""
    rows = sorted(
        (r["vid"], r["region_id"], r["ts"] / 1000.0)
        for r in truth.raw["records"]
        if r.get("cause") == "insert" and r.get("vid") is not None
    )
    out: list[Visit] = []
    for vid, region, t in rows:
        last = out[-1] if out else None
        if last and last.vid == vid and last.region == region and t - last.end_s <= 2 * interval_s:
            out[-1] = Visit(vid, region, last.start_s, t)
        else:
            out.append(Visit(vid, region, t, t))
    return out


def area_classes(truth: Truth) -> dict[int, str]:
    """Quiet: regions with at most the median number of records; busy: the rest (as E6)."""
    counts: dict[int, int] = {}
    for r in truth.raw["records"]:
        if r.get("cause") == "insert" and r.get("region_id") is not None:
            counts[r["region_id"]] = counts.get(r["region_id"], 0) + 1
    if not counts:
        return {}
    median = float(np.median(list(counts.values())))
    return {region: ("quiet" if c <= median else "busy") for region, c in counts.items()}


def sample_targets(
    truth: Truth,
    count: int,
    seed: int,
    speed_prior: A2Prior,
    report_interval_s: float,
    n_min: int,
    k_min: int,
    at_s: float,
    road_rates: dict[str, float],
    thresholds: tuple[int, ...],
    worst_case: bool = True,
    definition: str = "limit",
    speeding_tables: dict[str, tuple[float, ...]] | None = None,
) -> tuple[list[Target], dict[str, float]]:
    """About ``count`` targets, half speeding where the data allows (stratified). ``at_s`` is
    when the attacker decides (the last query the cloud saw): the indexes given are every
    index that held the area's records for W at any time up to then, including ones later
    consolidated (SPEC-QUESTION 97). ``speeding_tables``: the fitted baseline's
    P(speeding | m bin) per road type and for "rare" (SPEC-QUESTION 95). ``road_rates``: the
    public share of
    records over the limit per road type (and under "rare", for >= 100 km/h). Returns the
    targets and how balanced they could be, with the natural speeding rate."""
    gen = np.random.default_rng(seed)
    road_of = {(r["vid"], r["seq"]): r.get("road", "urban") for r in truth.raw.get("reports", [])}
    records = [r for r in truth.raw["records"] if r.get("cause") == "insert" and r.get("vid")]
    by_vid_region: dict[tuple[str, int], list[tuple[float, int, str, str]]] = {}
    for r in records:
        by_vid_region.setdefault((r["vid"], r["region_id"]), []).append(
            (
                r["ts"] / 1000.0,
                int(r["speed"]),
                r["rid"],
                road_of.get((r["vid"], r["seq"]), "urban"),
            )
        )
    natural = sum(
        1 for xs in by_vid_region.values() for x in xs if is_speeding(x[1], x[3], definition)
    ) / max(1, sum(len(xs) for xs in by_vid_region.values()))
    # rid -> (index, region) of every index that held it by at_s (indexed by record)
    held_by: dict[str, list[tuple[str, int]]] = {}
    for i in truth.raw.get("indexes", []):
        if i["first_seen"] <= at_s:
            for r in i["rids"]:
                held_by.setdefault(r, []).append((i["index_id"], i["region_id"]))
    region_times: dict[int, list[float]] = {}
    region_rids: dict[int, list[str]] = {}
    for (_vid, region), xs in sorted(by_vid_region.items()):
        for t, _speed, rid, _road in xs:
            region_times.setdefault(region, []).append(t)
            region_rids.setdefault(region, []).append(rid)
    for region in region_times:
        pairs = sorted(zip(region_times[region], region_rids[region], strict=True))
        region_times[region] = [t for t, _ in pairs]
        region_rids[region] = [r for _, r in pairs]
    classes = area_classes(truth)
    candidates: list[tuple[A3Prior, bool, str, int]] = []
    for k, v in enumerate(_visits(truth, report_interval_s)):
        span = v.end_s - v.start_s
        lo = v.end_s - WINDOW_S if span <= WINDOW_S else v.start_s
        hi = v.start_s if span <= WINDOW_S else v.end_s - WINDOW_S
        w0 = float(gen.uniform(lo, max(lo, hi)))
        w1 = w0 + WINDOW_S
        mine = [x for x in by_vid_region[(v.vid, v.region)] if w0 <= x[0] <= w1]
        if not mine:
            continue
        times = [x[0] for x in mine]
        presence = max(times) - min(times) + report_interval_s
        speeding = any(is_speeding(x[1], x[3], definition) for x in mine)
        road = min(mine)[3]  # the road V was first seen on in W
        limit = SPEEDING_KMH if definition == "rare" else LIMITS[road]
        rate = road_rates["rare" if definition == "rare" else road]
        times_r = region_times[v.region]
        a, b = bisect.bisect_left(times_r, w0), bisect.bisect_right(times_r, w1)
        area_rids = set(region_rids[v.region][a:b])
        index_ids = tuple(
            sorted({i for r in area_rids for i, region in held_by.get(r, ()) if region == v.region})
        )
        if not index_ids:
            continue  # the area's records for W were not on the cloud yet: nothing to attack
        prior = A3Prior(
            area=f"area {k}",
            window_start_s=w0,
            window_end_s=w1,
            presence_s=presence,
            report_interval_s=report_interval_s,
            n_min=n_min,
            k_min=k_min,
            speeding_kmh=limit,
            road_speeding_rate=rate,
            speeding_by_m=(speeding_tables or {}).get("rare" if definition == "rare" else road, ()),
            index_ids=index_ids if worst_case else None,
            speed_quantiles=speed_prior.speed_quantiles,
            workload_shape=speed_prior.workload_shape,
            workload_touch_profile=speed_prior.workload_touch_profile,
            workload_thresholds=thresholds,
        )
        candidates.append((prior, speeding, v.vid, v.region))
    pos = [c for c in candidates if c[1]]
    neg = [c for c in candidates if not c[1]]
    half = count // 2
    take_pos = min(len(pos), half)
    take_neg = min(len(neg), count - take_pos)
    chosen = [pos[i] for i in gen.permutation(len(pos))[:take_pos]] + [
        neg[i] for i in gen.permutation(len(neg))[:take_neg]
    ]
    chosen = [chosen[i] for i in gen.permutation(len(chosen))]
    targets = [
        Target(p, s, vid, region, classes.get(region, "busy")) for p, s, vid, region in chosen
    ]
    balance = {
        "candidates": float(len(candidates)),
        "candidates_speeding": float(len(pos)),
        "targets": float(len(targets)),
        "targets_speeding_share": (take_pos / len(targets)) if targets else float("nan"),
        "natural_record_speeding_rate": natural,
        "natural_target_speeding_rate": len(pos) / len(candidates) if candidates else float("nan"),
    }
    return targets, balance


def attack_inputs(targets: Sequence[Target]) -> list[A3Prior]:
    """What goes to the attack: the priors, nothing else."""
    return [t.prior for t in targets]


def upper_bound(
    truth: Truth,
    view: Any,
    targets: Sequence[Target],
    speed_hist: dict[str, Sequence[float]],
    live_only: bool,
) -> list[float]:
    """The ceiling (scoring side, SPEC-QUESTION 97): an attacker that knows which indexes held
    V's records and each query's range and what it returned. Each record's possible speeds are
    narrowed by every query that searched an index holding it (returned: inside the range; not
    returned while live and in the query's time window, under live_only: outside it); P(over
    the limit) is the public speed histogram of the road type within them, and the records in
    W of V's indexes are pooled: P = 1 - prod(1 - P_r)."""
    rec = {r["rid"]: r for r in truth.raw["records"]}
    idx_rids = {i["index_id"]: set(i["rids"]) for i in truth.raw.get("indexes", [])}
    # Indexed by record and by vehicle: the indexes holding each rid; each (vehicle, region)'s
    # inserted records with their times
    rid_idx: dict[str, list[str]] = {}
    for i, rids in idx_rids.items():
        for r in rids:
            rid_idx.setdefault(r, []).append(i)
    by_vr: dict[tuple[str, int], list[tuple[float, str]]] = {}
    for r in truth.raw["records"]:
        if r.get("cause") == "insert" and r.get("vid") is not None:
            by_vr.setdefault((r["vid"], r["region_id"]), []).append((r["ts"] / 1000.0, r["rid"]))
    pools: list[set[str]] = []
    for tgt in targets:
        w0, w1 = tgt.prior.window_start_s, tgt.prior.window_end_s
        mine = {rid for t, rid in by_vr.get((tgt.vid, tgt.region), ()) if w0 <= t <= w1}
        held = {i for r in mine for i in rid_idx.get(r, ())}
        pools.append({r for i in held for r in idx_rids[i]
                      if r in rec and w0 <= rec[r]["ts"] / 1000.0 <= w1})  # fmt: skip
    needed = set().union(*pools) if pools else set()
    idx_needed = {i: s & needed for i, s in idx_rids.items() if s & needed}
    by_query = {q["adversary_query"]: q for q in truth.raw["queries"]
                if q.get("adversary_query") is not None}  # fmt: skip
    feas: dict[str, Any] = {}  # only the records some target's pool needs
    for k, q in enumerate(view.queries):
        t = by_query[k]
        rng = np.zeros(256, bool)
        rng[t["lo"] : min(t["hi"], 255) + 1] = True
        fetched = set(q.fetched_rids)
        for i in q.index_ids:
            for r in idx_needed.get(i, ()):
                if r in fetched:
                    feas[r] = feas.get(r, np.ones(256, bool)) & rng
                elif live_only and r in rec:
                    x = rec[r]
                    live = x["valid_from"] <= q.time and (
                        x["valid_to"] is None or q.time < x["valid_to"]
                    )
                    in_t = (t["t1"] is None or x["ts"] >= t["t1"]) and (
                        t["t2"] is None or x["ts"] <= t["t2"]
                    )
                    if live and in_t:
                        feas[r] = feas.get(r, np.ones(256, bool)) & ~rng
    hist = {k: np.asarray(v, float) for k, v in speed_hist.items()}
    out = []
    for tgt, pool in zip(targets, pools, strict=True):
        road = "highway" if tgt.prior.speeding_kmh == LIMITS["highway"] else "urban"
        h = (
            hist["rare"]
            if tgt.prior.speeding_kmh == SPEEDING_KMH and "rare" in hist
            else hist[road]
        )
        limit = (
            tgt.prior.speeding_kmh if tgt.prior.speeding_kmh != SPEEDING_KMH else SPEEDING_KMH - 1
        )
        q_not = 1.0
        for r in pool:
            f = h * feas.get(r, np.ones(256, bool))
            total = f.sum()
            q_not *= 1.0 - (f[limit + 1 :].sum() / total if total else 0.5)
        out.append(1.0 - q_not)
    return out
