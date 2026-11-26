"""Scoring: the only module that loads ground truth (A §2 rule 1).

It receives an attack's output and the ground-truth file, and returns metrics. Nothing it
computes goes back into an attack.
"""

from __future__ import annotations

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
from rangesse.attacks.values import (
    SPEEDING_KMH,
    A2Result,
    prior_median,
    prior_speeding_rate,
)

GROUND_TRUTH_FILE = "ground_truth.json"


@dataclass(frozen=True)
class Truth:
    speed: dict[str, int]  # storage rid -> true speed (km/h, clamped)
    index_rids: dict[str, frozenset[str]]  # index_id -> rids it holds
    raw: dict[str, Any]


def load_ground_truth(folder: Path) -> Truth:
    path = Path(folder)
    if path.is_dir():
        path = path / GROUND_TRUTH_FILE
    raw = json.loads(path.read_text(encoding="utf-8"))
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
    """One row per checkpoint: tau-b (PQ frontier, spectral), resolution and oracle tau-b,
    weighted by each index's true size, over the indexes alive at the checkpoint; and the
    same over only the indexes some query touched. Baseline: a random order, tau-b 0."""
    rows = []
    for q, orders in sorted(result.checkpoints.items()):
        per = []
        for o in orders:
            weight = len(truth.index_rids.get(o.index_id, ())) or o.records
            resolution, oracle = pq_metrics(o.pq_structure, truth.speed)
            per.append(
                {
                    "w": weight,
                    "touched": o.sets > 0,
                    "pq": tau_b(o.pq_frontier, truth.speed),
                    "sp": tau_b(o.spectral, truth.speed),
                    "res": resolution,
                    "oracle": oracle,
                    "dropped": o.pq_dropped,
                    "applied": o.pq_applied,
                }
            )
        touched = [p for p in per if p["touched"]]
        sets = sum(p["applied"] + p["dropped"] for p in per)
        row: dict[str, Any] = {
            "queries": q,
            "queries_asked": queries_asked(truth).get(q - 1),
            "indexes": len(per),
            "indexes_touched": len(touched),
            "records": sum(p["w"] for p in per),
            "tau_pq": _weighted([(p["pq"], p["w"]) for p in per]),
            "tau_spectral": _weighted([(p["sp"], p["w"]) for p in per]),
            "resolution_pq": _weighted([(p["res"], p["w"]) for p in per]),
            "tau_pq_fixed_oracle": _weighted([(p["oracle"], p["w"]) for p in per]),
            "tau_pq_touched": _weighted([(p["pq"], p["w"]) for p in touched]),
            "tau_spectral_touched": _weighted([(p["sp"], p["w"]) for p in touched]),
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
    """Per checkpoint and orientation (oracle: the better reflection per index, chosen with
    ground truth; heuristic: the attacker's guess) and scope (all: every index alive at the
    checkpoint; touched: only indexes some query fetched from, since an untouched index's order
    is arbitrary): error and speeding classification, the
    no-leakage baseline (the prior median for every record; for speeding, guessing at the
    prior rate, whose expected precision is the true speeding share and expected recall the
    prior rate), and the advantage over it."""
    table = result.prior.speed_quantiles
    median = prior_median(table)
    rate = prior_speeding_rate(table)
    asked = queries_asked(truth)
    rows = []
    for (q, estimates), scope in (
        (item, s) for item in sorted(result.checkpoints.items()) for s in ("all", "touched")
    ):
        chosen: dict[str, list[tuple[float, int]]] = {"oracle": [], "heuristic": []}
        truths: list[int] = []
        agree = total = 0
        for est in estimates:
            if scope == "touched" and not est.sets:
                continue
            known = [
                (e, truth.speed[r])
                for r, e in zip(est.order, est.estimates, strict=True)
                if r in truth.speed
            ]
            if not known:
                continue
            forward = known
            backward = list(
                zip([e for e, _ in reversed(known)], [t for _, t in known], strict=True)
            )
            mae_f = sum(abs(e - t) for e, t in forward) / len(forward)
            mae_b = sum(abs(e - t) for e, t in backward) / len(backward)
            oracle_reverse = mae_b < mae_f
            chosen["oracle"] += backward if oracle_reverse else forward
            chosen["heuristic"] += backward if est.reverse else forward
            truths += [t for _, t in known]
            if est.sets:
                total += len(known)
                agree += len(known) if est.reverse == oracle_reverse else 0
        if not truths:
            continue
        base_pairs = [(median, t) for t in truths]
        base = _errors(base_pairs)
        true_share = sum(1 for t in truths if t >= SPEEDING_KMH) / len(truths)
        for orientation, pairs in chosen.items():
            err = _errors(pairs)
            precision, recall = _classification(pairs)
            row: dict[str, Any] = {
                "queries": q,
                "queries_asked": asked.get(q - 1),
                "order": result.order_kind,
                "prior": prior_name,
                "orientation": orientation,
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
                "heuristic_right": (agree / total if total else math.nan)
                if orientation == "heuristic"
                else math.nan,
            }
            row["advantage_mae"] = row["baseline_mae"] - row["mae"]
            row["advantage_within_5"] = row["within_5"] - row["baseline_within_5"]
            row["advantage_within_10"] = row["within_10"] - row["baseline_within_10"]
            row["advantage_precision"] = row["precision"] - row["baseline_precision"]
            row["advantage_recall"] = row["recall"] - row["baseline_recall"]
            rows.append(row)
    return rows
