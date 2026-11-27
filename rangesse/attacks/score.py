"""Scoring: the only module that loads ground truth (A §2 rule 1).

It receives an attack's output and the ground-truth file, and returns metrics. Nothing it
computes goes back into an attack.
"""

from __future__ import annotations

import gzip
import json
import math
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from scipy.stats import kendalltau

from rangesse.attacks.order import A1Result
from rangesse.attacks.ownership import Ownership
from rangesse.attacks.rsu import A6aResult, A6cResult, sessions_of
from rangesse.attacks.values import (
    SPEEDING_KMH,
    A2Result,
    prior_median,
    prior_speeding_rate,
)
from rangesse.attacks.vehicle import A3Decision
from rangesse.attacks.views import RsuView

GROUND_TRUTH_FILE = "ground_truth.json"


@dataclass(frozen=True)
class Truth:
    speed: dict[str, int]  # storage rid -> true speed (km/h, clamped)
    index_rids: dict[str, frozenset[str]]  # index_id -> rids it holds
    raw: dict[str, Any]


def load_ground_truth(folder: Path) -> Truth:
    path = Path(folder)
    if path.is_dir():
        plain = path / GROUND_TRUTH_FILE
        path = plain if plain.exists() else path / f"{GROUND_TRUTH_FILE}.gz"
    data = path.read_bytes()
    raw = json.loads((gzip.decompress(data) if path.suffix == ".gz" else data).decode("utf-8"))
    speed: dict[str, int] = {}
    for r in raw["records"]:
        speed.setdefault(r["rid"], int(r["speed"]))
    index_rids = {i["index_id"]: frozenset(i.get("rids", ())) for i in raw.get("indexes", [])}
    return Truth(speed, index_rids, raw)


# --- Ownership (A §3 step 1) ----------------------------------------------------------------


def score_ownership(own: Ownership, truth: Truth) -> dict[str, Any]:
    """How well the attacker attributed rids to indexes."""
    indexes = sorted(set(truth.index_rids) | set(own.owner))

    def same(i: str) -> bool:
        return own.owner.get(i, set()) == set(truth.index_rids.get(i, frozenset()))

    exact = sum(1 for i in indexes if same(i))
    total = sum(len(truth.index_rids.get(i, ())) for i in indexes)
    right = sum(
        len(own.owner.get(i, set()) & truth.index_rids.get(i, frozenset())) for i in indexes
    )
    wrong = sum(
        len(own.owner.get(i, set()) - truth.index_rids.get(i, frozenset())) for i in indexes
    )
    wrong_ids = [i for i in indexes if not same(i)]
    return {
        "indexes": len(indexes),
        "indexes_exact": exact,
        "rids_true": total,
        "rids_right": right,
        "rids_wrong": wrong,
        "recall": right / total if total else 1.0,
        "exact_share": exact / len(indexes) if indexes else 1.0,
        "mismatched": wrong_ids[:10],
    }


# --- Order metrics (A §3) ---------------------------------------------------------------------


def tau_b(order: Sequence[str], speed: dict[str, int]) -> float:
    """Kendall's tau-b between an order and the true speeds, the better reflection: |tau|.
    Equal speeds are ties. NaN when undefined (fewer than two records, or all speeds equal)."""
    rids = [r for r in order if r in speed]
    if len(rids) < 2:
        return math.nan
    values = [speed[r] for r in rids]
    if len(set(values)) < 2:
        return math.nan
    tau = kendalltau(np.arange(len(rids)), values, variant="b").statistic
    return abs(float(tau))


def _leaves(node: Any) -> list[str]:
    if isinstance(node, tuple):
        return [leaf for c in node[1] for leaf in _leaves(c)]
    return [node]


def _q_blocks(node: Any) -> Iterable[list[list[str]]]:
    """For every Q-node: its children's leaf lists, in order."""
    if not isinstance(node, tuple):
        return
    kind, children = node
    if kind == "Q":
        yield [_leaves(c) for c in children]
    for c in children:
        yield from _q_blocks(c)


def _s_statistic(x: np.ndarray, y: np.ndarray) -> tuple[int, int]:
    """Kendall's S = concordant - discordant over pairs untied in x, and the number of those
    pairs that are also untied in y."""
    s = 0
    untied = 0
    for i in range(len(x) - 1):
        dx = np.sign(x[i + 1 :] - x[i])
        dy = np.sign(y[i + 1 :] - y[i])
        s += int((dx * dy).sum())
        untied += int(((dx != 0) & (dy != 0)).sum())
    return s, untied


def pq_metrics(structure: Any, speed: dict[str, int]) -> tuple[float, float]:
    """(resolution, oracle tau-b over fixed pairs) of a PQ-tree.

    Resolution: the share of record pairs whose relative order the tree fixes, i.e. whose
    lowest common ancestor is a Q-node (SPEC-QUESTION 74). Oracle tau-b: tau-b where pairs the
    tree leaves free count as ties of the recovered order and each Q-node is oriented, with
    ground truth, the better way; an upper bound on the attack."""
    leaves = [r for r in _leaves(structure) if r in speed] if structure is not None else []
    n = len(leaves)
    if n < 2:
        return math.nan, math.nan
    n0 = n * (n - 1) // 2
    fixed = 0
    s_total = 0
    for block in _q_blocks(structure):
        xs: list[int] = []
        ys: list[int] = []
        for pos, child in enumerate(block):
            for r in child:
                if r in speed:
                    xs.append(pos)
                    ys.append(speed[r])
        sizes = [sum(1 for r in child if r in speed) for child in block]
        fixed += (sum(sizes) ** 2 - sum(c * c for c in sizes)) // 2
        s, _ = _s_statistic(np.array(xs), np.array(ys))
        s_total += abs(s)
    values = [speed[r] for r in leaves]
    _, counts = np.unique(values, return_counts=True)
    n2 = int(sum(c * (c - 1) // 2 for c in counts))
    n1 = n0 - fixed
    if n0 <= n2:
        return fixed / n0, math.nan  # every speed equal: tau-b is undefined
    if not fixed:
        return 0.0, 0.0  # nothing fixed: no information, every pair a tie
    oracle = s_total / math.sqrt((n0 - n1) * (n0 - n2))
    return fixed / n0, oracle


def _weighted(values: Sequence[tuple[float, float]]) -> float:
    pairs = [(v, w) for v, w in values if not math.isnan(v)]
    total = sum(w for _, w in pairs)
    return sum(v * w for v, w in pairs) / total if total else math.nan


def queries_asked(truth: Truth) -> dict[int, int]:
    """For each query the cloud saw (its number in the view), how many queries had been asked
    up to and including it."""
    out: dict[int, int] = {}
    for i, q in enumerate(truth.raw.get("queries", [])):
        if q.get("adversary_query") is not None:
            out[int(q["adversary_query"])] = i + 1
    return out


def score_a1(result: A1Result, truth: Truth) -> list[dict[str, Any]]:
    """One row per checkpoint, over the indexes alive at it, each weighted by its true size.

    Main figures are over touched records, those some query fetched (SPEC-QUESTION 85): the
    others carry no evidence. Figures over all records are secondary (``*_all``). Baseline: a
    random order, tau-b 0."""
    asked = queries_asked(truth)
    rows = []
    for q, orders in sorted(result.checkpoints.items()):
        per = []
        for o in orders:
            weight = len(truth.index_rids.get(o.index_id, ())) or o.records
            touched_speed = {r: s for r, s in truth.speed.items() if o.touches.get(r)}
            resolution, oracle = pq_metrics(o.pq_structure, touched_speed)
            resolution_all, oracle_all = pq_metrics(o.pq_structure, truth.speed)
            per.append(
                {
                    "w": weight,
                    "w_touched": sum(1 for r in o.pq_frontier if o.touches.get(r)),
                    "pq": tau_b(o.pq_frontier, touched_speed),
                    "sp": tau_b(o.spectral, touched_speed),
                    "res": resolution,
                    "oracle": oracle,
                    "pq_all": tau_b(o.pq_frontier, truth.speed),
                    "sp_all": tau_b(o.spectral, truth.speed),
                    "res_all": resolution_all,
                    "oracle_all": oracle_all,
                    "dropped": o.pq_dropped,
                    "applied": o.pq_applied,
                    "sets": o.sets,
                }
            )
        sets = sum(p["applied"] + p["dropped"] for p in per)

        def weighted(key: str, weight: str = "w_touched", per: list[dict[str, Any]] = per) -> float:
            return _weighted([(p[key], p[weight]) for p in per])

        row: dict[str, Any] = {
            "queries": q,
            "queries_asked": asked.get(q - 1),
            "indexes": len(per),
            "indexes_touched": sum(1 for p in per if p["sets"]),
            "records": sum(p["w"] for p in per),
            "records_touched": sum(p["w_touched"] for p in per),
            "tau_pq": weighted("pq"),
            "tau_spectral": weighted("sp"),
            "resolution_pq": weighted("res"),
            "tau_pq_fixed_oracle": weighted("oracle"),
            "tau_pq_all": weighted("pq_all", "w"),
            "tau_spectral_all": weighted("sp_all", "w"),
            "resolution_pq_all": weighted("res_all", "w"),
            "tau_pq_fixed_oracle_all": weighted("oracle_all", "w"),
            "sets": sets,
            "sets_dropped": sum(p["dropped"] for p in per),
            "baseline_tau": 0.0,
        }
        row["advantage_pq"] = row["tau_pq"] - row["baseline_tau"]
        row["advantage_spectral"] = row["tau_spectral"] - row["baseline_tau"]
        rows.append(row)
    return rows


# --- A2 (A §4) --------------------------------------------------------------------------------


def _classification(pairs: Sequence[tuple[float, int]]) -> tuple[float, float]:
    """Precision and recall of "speed >= 100" (NaN when undefined)."""
    tp = sum(1 for e, t in pairs if e >= SPEEDING_KMH and t >= SPEEDING_KMH)
    predicted = sum(1 for e, _ in pairs if e >= SPEEDING_KMH)
    actual = sum(1 for _, t in pairs if t >= SPEEDING_KMH)
    precision = tp / predicted if predicted else math.nan
    recall = tp / actual if actual else math.nan
    return precision, recall


def _errors(pairs: Sequence[tuple[float, int]]) -> dict[str, float]:
    if not pairs:
        return {"mae": math.nan, "within_5": math.nan, "within_10": math.nan}
    err = [abs(e - t) for e, t in pairs]
    return {
        "mae": sum(err) / len(err),
        "within_5": sum(1 for x in err if x <= 5) / len(err),
        "within_10": sum(1 for x in err if x <= 10) / len(err),
    }


def score_a2(result: A2Result, truth: Truth, prior_name: str) -> list[dict[str, Any]]:
    """Per checkpoint, orientation and scope.

    Orientation: ``oracle`` (the better reflection per index, chosen with ground truth),
    ``workload_fit`` and ``naive_rule`` (the attacker's two rules, SPEC-QUESTION 87). Scope:
    ``touched`` records, those some query fetched (main), and ``all`` records (secondary,
    SPEC-QUESTION 85). Each row: error and speeding classification; the no-leakage baseline
    (the prior median for every record; for speeding, guessing at the prior rate, whose
    expected precision is the true speeding share and expected recall the prior rate); the
    advantage over it; and, for a rule, how often it picks the oracle's orientation (over
    indexes some query touched, weighted by their touched records)."""
    table = result.prior.speed_quantiles
    median = prior_median(table)
    rate = prior_speeding_rate(table)
    asked = queries_asked(truth)
    rules = ("oracle", "workload_fit", "naive_rule")
    rows = []
    for q, estimates in sorted(result.checkpoints.items()):
        for scope in ("touched", "all"):
            chosen: dict[str, list[tuple[float, int]]] = {r: [] for r in rules}
            agree = {r: 0 for r in rules}
            total = 0
            truths: list[int] = []
            for est in estimates:
                keep = [
                    i
                    for i, r in enumerate(est.order)
                    if r in truth.speed and (scope == "all" or est.touches.get(r))
                ]
                if not keep:
                    continue
                t_ = [truth.speed[est.order[i]] for i in keep]
                fwd = [est.forward[i] for i in keep]
                bwd = [est.backward[i] for i in keep]
                mae_f = sum(abs(e - t) for e, t in zip(fwd, t_, strict=True)) / len(t_)
                mae_b = sum(abs(e - t) for e, t in zip(bwd, t_, strict=True)) / len(t_)
                reverse = {
                    "oracle": mae_b < mae_f,
                    "workload_fit": est.reverse_fit,
                    "naive_rule": est.reverse_naive,
                }
                for rule in rules:
                    chosen[rule] += list(zip(bwd if reverse[rule] else fwd, t_, strict=True))
                    if est.sets and reverse[rule] == reverse["oracle"]:
                        agree[rule] += len(keep)
                if est.sets:
                    total += len(keep)
                truths += t_
            if not truths:
                continue
            base = _errors([(median, t) for t in truths])
            true_share = sum(1 for t in truths if t >= SPEEDING_KMH) / len(truths)
            for rule, pairs in chosen.items():
                err = _errors(pairs)
                precision, recall = _classification(pairs)
                row: dict[str, Any] = {
                    "queries": q,
                    "queries_asked": asked.get(q - 1),
                    "estimator": result.estimator,
                    "prior": prior_name,
                    "orientation": rule,
                    "scope": scope,
                    "records": len(pairs),
                    **err,
                    "precision": precision,
                    "recall": recall,
                    "true_speeding_share": true_share,
                    "baseline_mae": base["mae"],
                    "baseline_within_5": base["within_5"],
                    "baseline_within_10": base["within_10"],
                    "baseline_precision": true_share,
                    "baseline_recall": rate,
                    "oracle_agreement": (agree[rule] / total if total else math.nan)
                    if rule != "oracle"
                    else math.nan,
                }
                row["advantage_mae"] = row["baseline_mae"] - row["mae"]
                row["advantage_within_5"] = row["within_5"] - row["baseline_within_5"]
                row["advantage_within_10"] = row["within_10"] - row["baseline_within_10"]
                row["advantage_precision"] = row["precision"] - row["baseline_precision"]
                row["advantage_recall"] = row["recall"] - row["baseline_recall"]
                rows.append(row)
    return rows


# --- A3 (A §5) --------------------------------------------------------------------------------


def auc(scores: Sequence[float], labels: Sequence[bool]) -> float:
    """Area under the ROC curve (the Mann-Whitney statistic, ties counted half)."""
    pos = [s for s, y in zip(scores, labels, strict=True) if y]
    neg = [s for s, y in zip(scores, labels, strict=True) if not y]
    if not pos or not neg:
        return math.nan
    order = sorted(scores)
    ranks: dict[float, float] = {}
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and order[j + 1] == order[i]:
            j += 1
        ranks[order[i]] = (i + j) / 2 + 1
        i = j + 1
    rank_sum = sum(ranks[s] for s in pos)
    return (rank_sum - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))


def score_a3(
    decisions: Sequence[A3Decision], labels: Sequence[bool], classes: Sequence[str]
) -> list[dict[str, Any]]:
    """Rows for all targets and per area class: accuracy, AUC and confident correct
    inferences (SPEC-QUESTION 89), each against the prior-only baseline."""
    rows = []
    for cls in ("all", "quiet", "busy"):
        idx = [i for i, c in enumerate(classes) if cls in ("all", c)]
        if not idx:
            continue
        d = [decisions[i] for i in idx]
        y = [labels[i] for i in idx]
        acc = sum(1 for x, t in zip(d, y, strict=True) if x.guess == t) / len(d)
        base_acc = sum(
            1 for x, t in zip(d, y, strict=True) if (x.baseline_probability > 0.5) == t
        ) / len(d)
        confident_speeding = sum(
            1 for x, t in zip(d, y, strict=True) if x.probability >= 0.95 and t
        ) / len(d)
        confident_any = sum(
            1
            for x, t in zip(d, y, strict=True)
            if (x.probability >= 0.95 and t) or (x.probability <= 0.05 and not t)
        ) / len(d)
        base_conf = sum(
            1 for x, t in zip(d, y, strict=True) if x.baseline_probability >= 0.95 and t
        ) / len(d)
        confident = [(x, t) for x, t in zip(d, y, strict=True) if x.confident_negative]
        rows.append(
            {
                "area_class": cls,
                "targets": len(d),
                "speeding_share": sum(y) / len(y),
                "accuracy": acc,
                "baseline_accuracy": base_acc,
                "advantage": acc - base_acc,
                "auc": auc([x.probability for x in d], y),
                "baseline_auc": auc([x.baseline_probability for x in d], y),
                "confident_correct_speeding": confident_speeding,
                "baseline_confident_correct_speeding": base_conf,
                "confident_correct_any": confident_any,
                "confident_negatives": len(confident),
                "confident_negative_error_rate": (
                    sum(1 for _, t in confident if t) / len(confident) if confident else math.nan
                ),
                "mean_m": sum(x.m for x in d) / len(d),
                "mean_n": sum(x.n for x in d) / len(d),
            }
        )
    return rows


# --- A6 (A §6) --------------------------------------------------------------------------------


def report_speeds(truth: Truth) -> dict[str, int]:
    """Envelope digest -> the reported speed of its RECORD (scoring only)."""
    speed_of = {(r["vid"], r["seq"]): int(r["speed"]) for r in truth.raw.get("reports", [])}
    out = {}
    for digest, env in truth.raw.get("envelopes", {}).items():
        key = (env["vid"], env["seq"])
        if env.get("type") == "RECORD" and key in speed_of:
            out[digest] = speed_of[key]
    return out


def score_a6a(
    result: A6aResult, truth: Truth, speed_table: Sequence[float]
) -> list[dict[str, Any]]:
    """Per estimator (main, naive): error against each visit's true mean reported speed, and
    speeding precision and recall, against the baseline of the public prior's median (and, for
    speeding, guessing at the prior's rate)."""
    speeds = report_speeds(truth)
    median = prior_median(speed_table)
    rate = prior_speeding_rate(speed_table)
    visits = []
    for v in result.visits:
        known = [speeds[d] for d in v.digests if d in speeds]
        if known:
            visits.append((v, sum(known) / len(known)))
    rows: list[dict[str, Any]] = []
    if not visits:
        return rows
    true_share = sum(1 for _, t in visits if t >= SPEEDING_KMH) / len(visits)
    base = _errors([(median, round(t)) for _, t in visits])
    for name in ("main", "naive"):
        pairs = [(v.main_kmh if name == "main" else v.naive_kmh, t) for v, t in visits]
        err = sum(abs(e - t) for e, t in pairs) / len(pairs)
        tp = sum(1 for e, t in pairs if e >= SPEEDING_KMH and t >= SPEEDING_KMH)
        predicted = sum(1 for e, _ in pairs if e >= SPEEDING_KMH)
        actual = sum(1 for _, t in pairs if t >= SPEEDING_KMH)
        rows.append(
            {
                "rsu_id": result.prior.rsu_id,
                "estimator": name,
                "visits": len(pairs),
                "interval_s": result.interval_s,
                "zone_m": result.zone_m,
                "mae": err,
                "baseline_mae": base["mae"],
                "advantage_mae": base["mae"] - err,
                "precision": tp / predicted if predicted else math.nan,
                "recall": tp / actual if actual else math.nan,
                "true_speeding_share": true_share,
                "baseline_precision": true_share,
                "baseline_recall": rate,
            }
        )
    return rows


def score_a6b(rsu_id: int, fetch_times: Sequence[float], truth: Truth) -> dict[str, Any]:
    """The share of all queries asked whose timing this RSU learnt, checked against ground truth
    (queries whose window reached the present with the RSU in S)."""
    queries = truth.raw.get("queries", [])
    expected = sum(
        1 for q in queries if q.get("rsus_read") and rsu_id in q.get("rsus_selected", [])
    )
    return {
        "rsu_id": rsu_id,
        "queries": len(queries),
        "learnt": len(fetch_times),
        "expected": expected,
        "share": len(fetch_times) / len(queries) if queries else math.nan,
    }


def score_a6c(result: A6cResult, a: RsuView, b: RsuView, truth: Truth) -> dict[str, Any]:
    """COLLUSION EXPERIMENT. Linking accuracy over sessions whose vehicle really did start a
    session at the second RSU within the window, against picking at random among the
    candidates."""
    env = truth.raw.get("envelopes", {})

    def vid_of(digests: Sequence[str]) -> str | None:
        vids = {env[d]["vid"] for d in digests if d in env}
        return next(iter(vids)) if len(vids) == 1 else None

    vid_a = {s.session: vid_of(s.digests) for s in sessions_of(a)}
    start_b = {s.session: (s.submits[0], vid_of(s.digests)) for s in sessions_of(b)}
    end_a = {s.session: s.submits[-1] for s in sessions_of(a)}
    right = total = 0
    random_hits = 0.0
    for link in result.links:
        vid = vid_a.get(link.ending)
        end = end_a[link.ending]
        truth_next = [
            s for s, (t, v) in start_b.items() if v == vid and end < t <= end + result.window_s
        ]
        if not truth_next or not link.candidates:
            continue
        total += 1
        right += int(link.starting in truth_next)
        random_hits += 1.0 / link.candidates
    return {
        "label": result.label,
        "rsus": f"{result.rsus[0]}-{result.rsus[1]}",
        "links_scored": total,
        "accuracy": right / total if total else math.nan,
        "random_baseline": random_hits / total if total else math.nan,
    }


def vehicles_per_index(truth: Truth) -> list[int]:
    """Distinct vehicles in each index the cloud held (from ground truth)."""
    vid_of = {r["rid"]: r.get("vid") for r in truth.raw.get("records", []) if r.get("vid")}
    return [
        len({vid_of[rid] for rid in i.get("rids", ()) if rid in vid_of})
        for i in truth.raw.get("indexes", [])
    ]


def vehicles_per_index_summary(counts: Sequence[int]) -> dict[str, Any]:
    if not counts:
        return {"indexes": 0}
    arr = np.array(counts)
    return {
        "indexes": len(counts),
        "min": int(arr.min()),
        "median": float(np.median(arr)),
        "p90": float(np.percentile(arr, 90)),
        "max": int(arr.max()),
        "single_vehicle_share": float(np.mean(arr == 1)),
        "at_most_2_share": float(np.mean(arr <= 2)),
    }
