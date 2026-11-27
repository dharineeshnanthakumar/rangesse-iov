"""The attack evaluation runner (docs/ATTACKS.md §8, AT-M4): generate traces, attack, score,
and write one CSV (per seed), one summary CSV (mean and 95% interval over seeds) and one JSON
metadata file per attack to results/attacks/.

    python -m rangesse.attacks.runner (--quick | --full | --estimate) [--out results/attacks]
        [--only A1,A3,A6] [--work-dir DIR] [--traces DIR]

Harness side: it runs simulations and holds ground truth. Each attack gets only its adversary
view and its prior object; scoring gets the attack's output and the ground truth.

Stages:
- A1/A2: one simulation per seed, queried by every workload x fetch policy stream, plus the A1
  variants "no past windows" (#83) and "scoped route" (#73).
- A3 (and A6a, A6b): one simulation per (n_min, k_min), area type (main, sparse) and seed,
  queried by every A3 workload x fetch policy stream, and by "no past windows" streams for the
  confident negatives (#88). Targets under both speeding definitions: per-road limit (main) and
  >= 100 km/h ("rare speeding").
- A6c: simulations at several fleet sizes, every neighbouring RSU pair pooled (a collusion
  experiment, labelled as such).
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import platform
import shutil
import subprocess
import sys
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import numpy as np

from rangesse.attacks import cache, publicdata, sampler, score
from rangesse.attacks.order import run_a1
from rangesse.attacks.prior import A1Prior, A2Prior
from rangesse.attacks.rsu import run_a6a, run_a6b, run_a6c
from rangesse.attacks.values import ESTIMATORS, run_a2
from rangesse.attacks.vehicle import run_a3
from rangesse.attacks.views import load_cloud_view, load_rsu_view
from rangesse.config import Config
from rangesse.eval.trace_export import LIMIT_THRESHOLDS, Stream, run_phase2, workload_from
from rangesse.sim.simulation import SimSettings

NO_DELETES = (
    "The simulation makes no deletes, so the deletion leakage of spec §10 (deletion counts, purge "
    "sets, pending-deletion records under rekeying) is not evaluated."
)
POLICIES = ("all_l2", "live_only")


@dataclass(frozen=True)
class Profile:
    name: str
    seeds: tuple[int, ...]
    # A1 / A2
    a1_grid: int
    a1_vehicles: int
    a1_seconds: float
    a1_queries: int  # asked per stream
    a1_workloads: tuple[str, ...]
    a1_variant_workloads: tuple[str, ...]  # for "no past windows" and "scoped route"
    a1_checkpoints: tuple[int, ...]
    a1_nk: tuple[int, int]  # (n_min, k_min) of the A1/A2 runs
    # A3
    a3_nk: tuple[tuple[int, int], ...]
    a3_main: tuple[int, int, float, float]  # grid side, vehicles, seconds, Delta
    a3_sparse: tuple[int, int, float, float]
    a3_queries: int
    a3_workloads: tuple[str, ...]
    a3_targets: int
    # A6c
    a6c_fleets: tuple[int, ...]
    a6c_grid: int
    a6c_seconds: float
    prior_seconds: float  # length of the independent simulation behind the matched prior


QUICK = Profile(
    name="quick",
    seeds=(1, 2),
    a1_grid=2,
    a1_vehicles=8,
    a1_seconds=300.0,
    a1_queries=60,
    a1_workloads=("uniform", "fixed:10", "realistic_limits"),
    a1_variant_workloads=("uniform",),
    a1_checkpoints=(10, 30),
    a1_nk=(4, 2),
    a3_nk=((1, 1), (16, 3)),
    a3_main=(2, 8, 400.0, 60.0),
    a3_sparse=(3, 3, 400.0, 10.0),
    a3_queries=60,
    a3_workloads=("realistic_limits",),
    a3_targets=40,
    a6c_fleets=(4, 8),
    a6c_grid=2,
    a6c_seconds=300.0,
    prior_seconds=300.0,
)

FULL = Profile(
    name="full",
    seeds=(1, 2, 3, 4, 5),
    a1_grid=3,
    a1_vehicles=30,
    a1_seconds=3600.0,
    a1_queries=15_000,
    a1_workloads=(
        "uniform",
        "fixed:1",
        "fixed:5",
        "fixed:10",
        "fixed:20",
        "fixed:50",
        "realistic_limits",
    ),
    a1_variant_workloads=("uniform", "fixed:10", "realistic_limits"),
    a1_checkpoints=(10, 30, 100, 300, 1000, 3000, 10000),
    a1_nk=(256, 10),  # the scheme's defaults (P2 §3)
    a3_nk=((1, 1), (16, 3), (64, 5), (256, 10)),
    a3_main=(3, 60, 2400.0, 60.0),
    a3_sparse=(6, 6, 7200.0, 10.0),
    a3_queries=1500,
    a3_workloads=("realistic_limits", "uniform", "fixed:10"),
    a3_targets=500,
    a6c_fleets=(10, 30, 60),
    a6c_grid=3,
    a6c_seconds=1800.0,
    prior_seconds=1800.0,
)


# --- Output helpers ---------------------------------------------------------------------------


def git_commit() -> str | None:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],  # noqa: S607
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def write_rows(path: Path, rows: Sequence[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fields: list[str] = []
    for r in rows:
        fields += [k for k in r if k not in fields]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for r in rows:
            w.writerow({k: _fmt(v) for k, v in r.items()})


def _fmt(v: Any) -> Any:
    if isinstance(v, float):
        return "" if math.isnan(v) else round(v, 6)
    return v


def summarise(rows: Sequence[dict[str, Any]], keys: Sequence[str]) -> list[dict[str, Any]]:
    """Mean and 95% interval (normal approximation, 1.96 standard errors) of every numeric
    column over seeds, per setting (the ``keys`` columns)."""
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for r in rows:
        groups.setdefault(tuple(r.get(k) for k in keys), []).append(r)
    out = []
    for key, group in groups.items():
        row: dict[str, Any] = dict(zip(keys, key, strict=True))
        row["seeds"] = len({g.get("seed") for g in group})
        numeric = [
            c
            for c in group[0]
            if c not in keys and c != "seed" and isinstance(group[0][c], int | float)
            and not isinstance(group[0][c], bool)
        ]  # fmt: skip
        for c in numeric:
            vals = [
                float(g[c]) for g in group
                if isinstance(g.get(c), int | float) and not math.isnan(float(g[c]))
            ]  # fmt: skip
            if not vals:
                row[c] = math.nan
                continue
            mean = float(np.mean(vals))
            half = (
                1.96 * float(np.std(vals, ddof=1)) / math.sqrt(len(vals))
                if len(vals) > 1
                else math.nan
            )
            row[c] = mean
            row[f"{c}_ci95"] = half
        out.append(row)
    return out


def progress(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


# --- A1 / A2 ----------------------------------------------------------------------------------


def a1_streams(p: Profile, seed: int) -> list[Stream]:
    streams = []
    for wl in p.a1_workloads:
        w = workload_from(wl, p.a1_queries, seed * 100 + 1, 256)
        for policy in POLICIES:
            streams.append(Stream(f"{_slug(wl)}__{policy}", w, policy))
    for wl in p.a1_variant_workloads:
        w = workload_from(wl, p.a1_queries, seed * 100 + 1, 256)
        streams.append(
            Stream(f"{_slug(wl)}__live_only__nopast", w, "live_only", past_windows=False)
        )
        streams.append(Stream(f"{_slug(wl)}__all_l2__scoped", w, "all_l2", route="scoped"))
    return streams


def _slug(workload: str) -> str:
    return workload.replace(":", "")


def _variant(stream: Stream) -> str:
    if not stream.past_windows:
        return "no_past_windows"
    if stream.route == "scoped":
        return "scoped_route"
    return "main"


def stream_specs(streams: Sequence[Stream], queries: int, workload_seed: int) -> list[Any]:
    """What a stream list is, for the trace cache's key."""
    return [
        {
            "name": s.name,
            "workload": None if s.workload is None else s.workload.name,
            "queries": queries,
            "workload_seed": workload_seed,
            "fetch_policy": s.fetch_policy,
            "past_windows": s.past_windows,
            "route": s.route,
        }
        for s in streams
    ]


def trace(traces: Path, spec: dict[str, Any], generate: Any) -> Path:
    """The cached trace of a scenario, generated first when it is not cached."""
    folder, hit = cache.cached(traces, spec, generate)
    progress(f"  trace {folder.name}: {'cached' if hit else 'generated'}")
    return folder


def run_a1a2(
    p: Profile, seed: int, work: Path, meta: dict[str, Any], traces: Path
) -> tuple[list[dict[str, Any]], ...]:
    settings = SimSettings(rows=p.a1_grid, cols=p.a1_grid, vehicles=p.a1_vehicles, seed=seed)
    cfg = Config(n_min=p.a1_nk[0], k_min=p.a1_nk[1])
    streams = a1_streams(p, seed)
    spec = {
        "kind": "A1A2", "cfg": cfg, "settings": settings, "seconds": p.a1_seconds,
        "queries": p.a1_queries, "seed": seed,
        "streams": stream_specs(streams, p.a1_queries, seed * 100 + 1),
    }  # fmt: skip
    folder = trace(
        traces,
        spec,
        lambda out: run_phase2(
            out, cfg, settings, p.a1_seconds, p.a1_queries, seed, streams=streams
        ),
    )
    priors: dict[tuple[str, str], A2Prior] = {}
    speeds = publicdata.simulated_speeds(settings, p.prior_seconds, seed + 1000, work)
    for wl in p.a1_workloads:
        priors[(wl, "matched")] = publicdata.matched_prior_from(speeds, seed + 1000, wl)
        priors[(wl, "mismatched")] = publicdata.mismatched_prior(seed + 2000, wl)
    a1_rows, a2_rows, own_rows = [], [], []
    for s in streams:
        assert s.workload is not None
        wl = next(w for w in p.a1_workloads if workload_from(w, 1, 0, 256).name == s.workload.name)
        labels = {
            "seed": seed,
            "workload": wl,
            "fetch_policy": s.fetch_policy,
            "variant": _variant(s),
        }
        base = folder / s.name
        view = load_cloud_view(base / "adversary" / "cloud")
        truth = score.load_ground_truth(base / "ground_truth")
        a1 = run_a1(view, A1Prior(), p.a1_checkpoints)
        own = score.score_ownership(a1.ownership, truth)
        own.pop("mismatched", None)
        own_rows.append({**labels, **own})
        for r in score.score_a1(a1, truth):
            a1_rows.append({**labels, **r})
        if labels["variant"] == "main":
            for prior_name in ("matched", "mismatched"):
                prior = priors[(wl, prior_name)]
                for est in ESTIMATORS:
                    for r in score.score_a2(run_a2(a1, prior, est), truth, prior_name):
                        a2_rows.append({**labels, **r})
        progress(f"  A1/A2 seed {seed} {s.name}: {len(view.queries)} visible queries")
    meta.setdefault("a2_priors", {})[str(seed)] = {
        f"{wl}/{name}": pr.to_metadata() for (wl, name), pr in priors.items()
    }
    return a1_rows, a2_rows, own_rows


# --- A3 and A6 --------------------------------------------------------------------------------


def a3_streams(p: Profile, seed: int) -> list[Stream]:
    streams = []
    for wl in p.a3_workloads:
        w = workload_from(wl, p.a3_queries, seed * 100 + 3, 256)
        for policy in POLICIES:
            streams.append(Stream(f"{_slug(wl)}__{policy}", w, policy))
        streams.append(
            Stream(f"{_slug(wl)}__live_only__nopast", w, "live_only", past_windows=False)
        )
    return streams


def occupancy(truth: score.Truth, interval_s: float) -> dict[str, float]:
    """How many vehicles were present in a region at once: a vehicle is present from its first to
    its last record of a visit, plus one report interval."""
    recs = sorted(
        (r["vid"], r["region_id"], r["ts"] / 1000.0)
        for r in truth.raw.get("records", [])
        if r.get("vid") and r.get("cause") == "insert"
    )
    visits: list[list[Any]] = []
    for vid, region, t in recs:
        if (
            visits
            and visits[-1][0] == vid
            and visits[-1][1] == region
            and t - visits[-1][3] <= 2 * interval_s
        ):
            visits[-1][3] = t
        else:
            visits.append([vid, region, t, t])
    events: dict[int, list[tuple[float, int]]] = {}
    for _vid, region, a, b in visits:
        events.setdefault(region, []).extend([(a, 1), (b + interval_s, -1)])
    over = total = 0.0
    peak = 0
    for evs in events.values():
        evs.sort()
        level = 0
        for (t, step), (t2, _) in zip(evs, [*evs[1:], (evs[-1][0], 0)], strict=True):
            level += step
            peak = max(peak, level)
            if level > 0:
                total += t2 - t
                if level > 2:
                    over += t2 - t
    return {
        "occupied_s": total,
        "share_over_2": over / total if total else math.nan,
        "max_present": float(peak),
    }


def run_a3_setting(
    p: Profile,
    seed: int,
    nk: tuple[int, int],
    area: str,
    work: Path,
    meta: dict[str, Any],
    traces: Path,
) -> tuple[list[dict[str, Any]], ...]:
    grid_side, vehicles, seconds, delta = p.a3_main if area == "main" else p.a3_sparse
    settings = SimSettings(rows=grid_side, cols=grid_side, vehicles=vehicles, seed=seed)
    cfg = Config(n_min=nk[0], k_min=nk[1], delta_s=delta, b_max=max(Config().b_max, nk[0]))
    streams = a3_streams(p, seed)
    spec = {
        "kind": "A3", "area": area, "cfg": cfg, "settings": settings, "seconds": seconds,
        "queries": p.a3_queries, "seed": seed,
        "streams": stream_specs(streams, p.a3_queries, seed * 100 + 3),
    }  # fmt: skip
    folder = trace(
        traces,
        spec,
        lambda out: run_phase2(out, cfg, settings, seconds, p.a3_queries, seed, streams=streams),
    )
    setting = {"seed": seed, "n_min": nk[0], "k_min": nk[1], "area_type": area}
    first = score.load_ground_truth(folder / streams[0].name / "ground_truth")
    vpi = {**setting, **score.vehicles_per_index_summary(score.vehicles_per_index(first))}
    vpi.update(occupancy(first, settings.report_interval_s))
    progress(f"  A3 {area} {nk} seed {seed}: vehicles per index {vpi}")
    calib = publicdata.simulated_reports(
        settings, p.prior_seconds, seed + 3000, work / f"cal{seed}"
    )
    rates = publicdata.road_speeding_rates(calib)
    a3_rows, balance_rows, a6a_rows, a6b_rows = [], [], [], []
    for s in streams:
        assert s.workload is not None
        wl = next(w for w in p.a3_workloads if workload_from(w, 1, 0, 256).name == s.workload.name)
        thresholds = LIMIT_THRESHOLDS if wl == "realistic_limits" else ()
        prior = A2Prior(
            speed_quantiles=publicdata.quantile_table([v for v, _ in calib]),
            prior_source=f"matched: independent simulation, seed {seed + 3000}",
            workload_shape=f"{publicdata.WORKLOAD_SHAPE}; workload {wl}",
            workload_touch_profile=publicdata.touch_profile(wl, seed + 4000),
        )
        base = folder / s.name
        view = load_cloud_view(base / "adversary" / "cloud")
        truth = score.load_ground_truth(base / "ground_truth")
        labels = {**setting, "workload": wl, "fetch_policy": s.fetch_policy, "variant": _variant(s)}
        if not view.queries:
            progress(f"    {s.name}: no query reached the cloud")
            continue
        a1 = run_a1(view, A1Prior(), (len(view.queries),))
        at = view.queries[-1].time
        for definition in ("limit", "rare"):
            targets, balance = sampler.sample_targets(
                truth, p.a3_targets, seed + 5, prior, settings.report_interval_s, nk[0], nk[1],
                at, rates, thresholds, definition=definition,
            )  # fmt: skip
            balance_rows.append({**labels, "definition": definition, **balance})
            if not targets:
                continue
            decisions = run_a3(view, a1, sampler.attack_inputs(targets))
            for r in score.score_a3(
                decisions, [t.speeding for t in targets], [t.area_class for t in targets]
            ):
                a3_rows.append({**labels, "definition": definition, **r})
            meta.setdefault("a3_granted_fields", sorted(asdict(targets[0].prior)))
        if area == "main" and nk == p.a3_nk[0] and labels["variant"] == "main":
            for rsu in sorted(base.glob("adversary/rsu_*")):
                rid = int(rsu.name.split("_")[1])
                rview = load_rsu_view(rsu)
                if s.fetch_policy == POLICIES[0]:
                    res = run_a6a(rview, publicdata.a6_prior(settings, rid))
                    for r in score.score_a6a(res, truth, prior.speed_quantiles):
                        a6a_rows.append({"seed": seed, **r})
                a6b_rows.append({"seed": seed, "workload": wl, "fetch_policy": s.fetch_policy,
                                 **score.score_a6b(rid, run_a6b(rview), truth)})  # fmt: skip
    meta.setdefault("a3_rates", {})[f"{seed}/{area}/{nk}"] = rates
    return a3_rows, balance_rows, [vpi], a6a_rows, a6b_rows


def run_a6c_fleet(p: Profile, seed: int, fleet: int, traces: Path) -> list[dict[str, Any]]:
    settings = SimSettings(rows=p.a6c_grid, cols=p.a6c_grid, vehicles=fleet, seed=seed)
    spec = {"kind": "A6c", "cfg": Config(), "settings": settings, "seconds": p.a6c_seconds,
            "queries": 10, "seed": seed}  # fmt: skip
    folder = trace(
        traces, spec, lambda out: run_phase2(out, Config(), settings, p.a6c_seconds, 10, seed)
    )
    truth = score.load_ground_truth(folder / "ground_truth")
    views = {int(d.name.split("_")[1]): load_rsu_view(d) for d in folder.glob("adversary/rsu_*")}
    sites = {r["rsu_id"]: (r["lat"], r["lon"]) for r in truth.raw["rsus"]}
    pairs = []
    for a in sites:
        for b in sites:
            if a != b and abs(sites[a][0] - sites[b][0]) + abs(sites[a][1] - sites[b][1]) < 0.0055:
                pairs.append((a, b))  # neighbours along a road (500 m apart)
    right = total = 0.0
    rand = 0.0
    for a, b in pairs:
        res = run_a6c(views[a], views[b])
        r = score.score_a6c(res, views[a], views[b], truth)
        if r["links_scored"]:
            total += r["links_scored"]
            right += r["accuracy"] * r["links_scored"]
            rand += r["random_baseline"] * r["links_scored"]
    return [
        {
            "seed": seed,
            "label": "collusion experiment",
            "vehicles": fleet,
            "vehicles_per_rsu": fleet / len(sites),
            "pairs": len(pairs),
            "links": int(total),
            "accuracy": right / total if total else math.nan,
            "random_baseline": rand / total if total else math.nan,
            "advantage": (right - rand) / total if total else math.nan,
        }
    ]


# --- SUMMARY.md sections ----------------------------------------------------------------------

SECTIONS: list[tuple[str, str, list[str], list[str]]] = [
    # (file, title, setting columns, metric columns)
    ("A1", "A1: order reconstruction (cloud)",
     ["workload", "fetch_policy", "variant", "queries", "queries_asked"],
     ["tau_pq", "tau_spectral", "resolution_pq", "tau_pq_fixed_oracle", "sets_dropped"]),
    ("A1_ownership", "A1 step 1: rid ownership", ["workload", "fetch_policy", "variant"],
     ["exact_share", "rids_wrong"]),
    ("A2", "A2: value reconstruction (cloud); interval estimator, workload-fit orientation, "
     "touched records", ["workload", "fetch_policy", "prior", "queries"],
     ["mae", "baseline_mae", "advantage_mae", "within_10", "precision", "recall",
      "oracle_agreement"]),
    ("A3", "A3: per-vehicle inference (cloud); all area classes",
     ["n_min", "k_min", "area_type", "workload", "fetch_policy", "variant", "definition"],
     ["targets", "accuracy", "baseline_accuracy", "advantage", "auc",
      "confident_correct_speeding", "confident_negatives", "confident_negative_error_rate"]),
    ("A3_vehicles_per_index", "A3: distinct vehicles per index",
     ["n_min", "k_min", "area_type"],
     ["indexes", "median", "p90", "max", "single_vehicle_share", "at_most_2_share",
      "share_over_2", "max_present"]),
    ("A3_balance", "A3: target balance and natural speeding rate",
     ["n_min", "k_min", "area_type", "definition"],
     ["candidates", "candidates_speeding", "targets", "targets_speeding_share",
      "natural_record_speeding_rate"]),
    ("A6a", "A6a: speed from dwell time (RSU)", ["rsu_id", "estimator"],
     ["visits", "mae", "baseline_mae", "advantage_mae", "precision", "recall"]),
    ("A6b", "A6b: query timing disclosure (RSU)", ["rsu_id", "workload", "fetch_policy"],
     ["share", "learnt", "expected"]),
    ("A6c", "A6c: linking across RSUs (COLLUSION EXPERIMENT)", ["vehicles"],
     ["vehicles_per_rsu", "links", "accuracy", "random_baseline", "advantage"]),
]  # fmt: skip


def _cell(row: dict[str, str], col: str) -> str:
    v = row.get(col, "")
    if v in ("", None):
        return ""
    try:
        x = float(v)
    except ValueError:
        return v
    ci = row.get(f"{col}_ci95", "")
    text = f"{x:.3g}" if abs(x) < 1000 else f"{x:.0f}"
    return f"{text} ± {float(ci):.2g}" if ci not in ("", None) else text


def summary_sections(folder: Path) -> list[str]:
    """Markdown sections for SUMMARY.md from the summary CSVs in ``folder`` (mean and 95%
    interval over seeds), largest checkpoint only for A1 and A2 (the CSVs have them all)."""
    lines = ["# Attack evaluation (docs/ATTACKS.md)", ""]
    metas = sorted(folder.glob("*.json"))
    if metas:
        meta = json.loads(metas[0].read_text())
        lines += [
            f"Profile `{meta.get('profile')}`, seeds {meta.get('seeds')}, git commit "
            f"{meta.get('git_commit')}. Mean ± 95% interval (1.96 standard errors) over seeds; "
            "per-seed rows, all checkpoints and the granted prior knowledge are in "
            "results/attacks/.",
            "",
            f"- {NO_DELETES}",
            "",
        ]
    for name, title, keys, metrics in SECTIONS:
        path = folder / f"{name}_summary.csv"
        if not path.exists():
            continue
        with open(path, newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        if name == "A2":
            rows = [
                r for r in rows
                if r.get("estimator") == "interval" and r.get("orientation") == "workload_fit"
                and r.get("scope") == "touched"
            ]  # fmt: skip
        if name == "A3":
            rows = [r for r in rows if r.get("area_class") == "all"]
        if name in ("A1", "A2"):
            last: dict[tuple[str, ...], dict[str, str]] = {}
            for r in rows:
                k = tuple(r.get(c, "") for c in keys if c not in ("queries", "queries_asked"))
                if k not in last or float(r["queries"]) > float(last[k]["queries"]):
                    last[k] = r
            rows = list(last.values())
        cols = [c for c in keys + metrics if any(r.get(c, "") != "" for r in rows)]
        lines += [f"## {title}", "", "| " + " | ".join(cols) + " |", "|" + " --- |" * len(cols)]
        lines += ["| " + " | ".join(_cell(r, c) for c in cols) + " |" for r in rows]
        lines.append("")
    return lines


# --- Main -------------------------------------------------------------------------------------


def estimate(p: Profile) -> dict[str, Any]:
    a1_streams_n = len(p.a1_workloads) * len(POLICIES) + 2 * len(p.a1_variant_workloads)
    a3_streams_n = len(p.a3_workloads) * (len(POLICIES) + 1)
    return {
        "profile": p.name,
        "seeds": len(p.seeds),
        "a1_simulations": len(p.seeds),
        "a1_streams_per_simulation": a1_streams_n,
        "a1_queries_asked_total": len(p.seeds) * a1_streams_n * p.a1_queries,
        "a1_simulated_seconds_each": p.a1_seconds,
        "a3_simulations": len(p.seeds) * len(p.a3_nk) * 2,
        "a3_streams_per_simulation": a3_streams_n,
        "a3_queries_asked_total": len(p.seeds) * len(p.a3_nk) * 2 * a3_streams_n * p.a3_queries,
        "a3_simulated_seconds": {"main": p.a3_main[2], "sparse": p.a3_sparse[2]},
        "a6c_simulations": len(p.seeds) * len(p.a6c_fleets),
        "prior_simulations": len(p.seeds) * (len(p.a1_workloads) + len(p.a3_nk) * 2),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="attack evaluation runner (docs/ATTACKS.md §8)")
    which = ap.add_mutually_exclusive_group(required=True)
    which.add_argument("--quick", action="store_true")
    which.add_argument("--full", action="store_true")
    which.add_argument("--estimate", action="store_true", help="print the planned work for --full")
    ap.add_argument("--out", default="results/attacks")
    ap.add_argument("--only", default="A1,A3,A6", help="A1 (with A2), A3 (with A6a, A6b), A6 (A6c)")
    ap.add_argument("--work-dir", help="scratch space for prior simulations (default OUT/tmp)")
    ap.add_argument("--traces", help="trace cache (default OUT/traces)")
    args = ap.parse_args(argv)
    if args.estimate:
        print(json.dumps(estimate(FULL), indent=2))
        return 0
    p = QUICK if args.quick else FULL
    out = Path(args.out)
    work = Path(args.work_dir) if args.work_dir else out / "tmp"
    traces = Path(args.traces) if args.traces else out / "traces"
    work.mkdir(parents=True, exist_ok=True)
    only = {x.strip().upper() for x in args.only.split(",")}
    started = time.time()
    common = {
        "started": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(started)),
        "profile": p.name,
        "git_commit": git_commit(),
        "python": platform.python_version(),
        "machine": platform.platform(),
        "seeds": list(p.seeds),
        "settings": asdict(p),
        "notes": [NO_DELETES],
    }

    def finish(
        name: str, rows: list[dict[str, Any]], keys: Sequence[str], meta: dict[str, Any]
    ) -> None:
        write_rows(out / f"{name}.csv", rows)
        write_rows(out / f"{name}_summary.csv", summarise(rows, keys))
        meta = {**common, **meta, "attack": name, "runtime_s": round(time.time() - started, 1)}
        (out / f"{name}.json").write_text(json.dumps(meta, indent=2, default=str) + "\n")

    if "A1" in only:
        progress("A1/A2")
        meta: dict[str, Any] = {"granted_A1": A1Prior().to_metadata()}
        a1, a2, own = [], [], []
        for seed in p.seeds:
            r1, r2, ro = run_a1a2(p, seed, work, meta, traces)
            a1 += r1
            a2 += r2
            own += ro
        finish("A1", a1, ("workload", "fetch_policy", "variant", "queries"), {
            **meta, "workloads": list(p.a1_workloads), "limit_thresholds": list(LIMIT_THRESHOLDS),
            "checkpoint_note": "queries = queries the cloud saw; queries_asked alongside (#83)",
        })  # fmt: skip
        finish("A1_ownership", own, ("workload", "fetch_policy", "variant"), {})
        finish(
            "A2",
            a2,
            ("workload", "fetch_policy", "estimator", "prior", "orientation", "scope", "queries"),
            meta,
        )
    if "A3" in only:
        progress("A3, A6a, A6b")
        meta = {"limit_thresholds": list(LIMIT_THRESHOLDS), "speeding": "over the posted limit "
                "(50 km/h urban, 100 km/h highway); variant 'rare': >= 100 km/h"}  # fmt: skip
        a3, bal, vpi, a6a, a6b = [], [], [], [], []
        for seed in p.seeds:
            for area in ("main", "sparse"):
                for nk in p.a3_nk:
                    r = run_a3_setting(p, seed, nk, area, work, meta, traces)
                    a3 += r[0]
                    bal += r[1]
                    vpi += r[2]
                    a6a += r[3]
                    a6b += r[4]
        keys = (
            "n_min",
            "k_min",
            "area_type",
            "workload",
            "fetch_policy",
            "variant",
            "definition",
            "area_class",
        )
        finish("A3", a3, keys, meta)
        finish("A3_balance", bal, keys[:-1], {})
        finish("A3_vehicles_per_index", vpi, ("n_min", "k_min", "area_type"), {})
        finish(
            "A6a",
            a6a,
            ("rsu_id", "estimator"),
            {"granted": "A6Prior per RSU (rsu_id, position, coverage, roads, neighbours)"},
        )
        finish("A6b", a6b, ("rsu_id", "workload", "fetch_policy"), {})
    if "A6" in only:
        progress("A6c")
        rows = []
        for seed in p.seeds:
            for fleet in p.a6c_fleets:
                rows += run_a6c_fleet(p, seed, fleet, traces)
        finish("A6c", rows, ("vehicles",), {"label": "collusion experiment (A §6, A6c)"})
    shutil.rmtree(work, ignore_errors=True)
    progress(f"done in {(time.time() - started) / 60:.1f} min; results in {out}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
