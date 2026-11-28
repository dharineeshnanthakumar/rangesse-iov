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
import functools
import hashlib
import json
import math
import multiprocessing
import platform
import shutil
import subprocess
import sys
import time
from collections.abc import Sequence
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import numpy as np
from scipy.stats import t as student_t

from rangesse.attacks import cache, publicdata, sampler, score, vehicle
from rangesse.attacks.order import run_a1
from rangesse.attacks.prior import A1Prior, A2Prior
from rangesse.attacks.rsu import run_a6a, run_a6b, run_a6c
from rangesse.attacks.values import ESTIMATORS, run_a2
from rangesse.attacks.vehicle import run_a3
from rangesse.attacks.views import load_cloud_view, load_rsu_view
from rangesse.config import Config
from rangesse.eval.trace_export import (
    LIMIT_THRESHOLDS,
    Stream,
    run_phase2,
    variant_label,
    workload_from,
)
from rangesse.sim.simulation import SimSettings

NO_DELETES = (
    "The simulation makes no deletes, so the deletion leakage of spec §10 (deletion counts, purge "
    "sets, pending-deletion records under rekeying) is not evaluated."
)
POLICIES = ("all_l2", "live_only")


@dataclass(frozen=True)
class Profile:
    name: str
    seeds: tuple[int, ...]  # A3 and A6
    # A1 / A2
    a1_seeds: tuple[int, ...]
    a1_grid: int
    a1_vehicles: int
    a1_seconds: float
    a1_queries: int  # asked per stream
    a1_workloads: tuple[str, ...]
    a1_variant_workloads: tuple[str, ...]  # for "no past windows" and "scoped route"
    a1_checkpoints: tuple[int, ...]  # queries the cloud saw; the stream's last is added
    a1_nk: tuple[int, int]  # (n_min, k_min) of the A1/A2 runs
    a1_time_cap_s: float | None  # per index, PQ-tree reductions (reported)
    # A3
    a3_nk: tuple[tuple[int, int], ...]
    a3_main: tuple[int, int, float, float]  # grid side, vehicles, seconds, Delta
    a3_sparse: tuple[int, int, float, float]
    a3_queries: int
    a3_workloads: tuple[str, ...]
    a3_targets: int
    a3_skip: tuple[tuple[str, int, int], ...]  # (area, n_min, k_min) not attacked
    # A6c
    a6c_fleets: tuple[int, ...]
    a6c_grid: int
    a6c_seconds: float
    prior_seconds: float  # length of the independent simulation behind the matched prior
    # Running
    workers: int  # settings run at once, in worker processes
    a1_parallel: int  # at most this many A1/A2 tasks at once (each holds a large trace)
    mode: str  # trace mode: "real" or "leakage_only" (SPEC-QUESTION 94)


QUICK = Profile(
    name="quick",
    seeds=(1, 2),
    a1_seeds=(1, 2),
    a1_grid=2,
    a1_vehicles=8,
    a1_seconds=300.0,
    a1_queries=60,
    a1_workloads=("uniform", "fixed:10", "realistic_limits"),
    a1_variant_workloads=("uniform",),
    a1_checkpoints=(10, 30),
    a1_nk=(4, 2),
    a1_time_cap_s=30.0,
    a3_nk=((1, 1), (16, 3)),
    a3_main=(2, 8, 400.0, 60.0),
    a3_sparse=(3, 3, 400.0, 10.0),
    a3_queries=60,
    a3_workloads=("realistic_limits",),
    a3_targets=40,
    a3_skip=(("sparse", 16, 3),),
    a6c_fleets=(4, 8),
    a6c_grid=2,
    a6c_seconds=300.0,
    prior_seconds=300.0,
    workers=2,
    a1_parallel=1,
    mode="real",
)

FULL = Profile(
    name="full",
    seeds=(1, 2, 3, 4, 5),
    a1_seeds=(1, 2, 3),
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
    a1_checkpoints=(10, 30, 100, 300, 1000, 3000, 5000, 10000, 15000),
    a1_nk=(256, 10),  # the scheme's defaults (P2 §3)
    a1_time_cap_s=120.0,
    a3_nk=((1, 1), (16, 3), (64, 5), (256, 10)),
    a3_main=(3, 60, 2400.0, 60.0),
    a3_sparse=(6, 6, 25_000.0, 10.0),
    a3_queries=1500,
    a3_workloads=("realistic_limits", "uniform", "fixed:10"),
    a3_targets=500,
    a3_skip=(("sparse", 64, 5), ("sparse", 256, 10)),  # too few indexes (#88 decisions)
    a6c_fleets=(10, 30, 60),
    a6c_grid=3,
    a6c_seconds=1800.0,
    prior_seconds=1800.0,
    workers=4,
    a1_parallel=2,
    mode="leakage_only",
)
PROFILES = {p.name: p for p in (QUICK, FULL)}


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
    """Mean and 95% confidence interval of every numeric column over seeds, per setting (the
    ``keys`` columns): half-width t(0.975, n - 1) standard errors, Student t, since there are
    only a few seeds (3 for A1/A2, 5 for the rest; 1.96 would understate the interval)."""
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
                float(student_t.ppf(0.975, len(vals) - 1))
                * float(np.std(vals, ddof=1))
                / math.sqrt(len(vals))
                if len(vals) > 1
                else math.nan
            )
            row[c] = mean
            row[f"{c}_ci95"] = half
        out.append(row)
    return out


A3_KEYS = ("n_min", "k_min", "area_type", "workload", "fetch_policy", "variant", "definition",
           "area_class")  # fmt: skip
# The setting columns each attack's summary groups by (mean and interval over seeds)
SUMMARY_KEYS: dict[str, tuple[str, ...]] = {
    "A1": ("workload", "fetch_policy", "variant", "checkpoint", "queries"),
    "A1_ownership": ("workload", "fetch_policy", "variant"),
    "A2": (
        "workload",
        "fetch_policy",
        "estimator",
        "prior",
        "orientation",
        "scope",
        "checkpoint",
        "queries",
    ),
    "A3": A3_KEYS,
    "A3_balance": A3_KEYS[:-1],
    "A3_vehicles_per_index": ("n_min", "k_min", "area_type"),
    "A3_indexing": ("n_min", "k_min", "area_type", "reason"),
    "A6a": ("rsu_id", "estimator"),
    "A6b": ("rsu_id", "workload", "fetch_policy"),
    "A6c": ("vehicles",),
}
# A1/A2 checkpoint labels: a fixed query count; the smallest of the seeds' last visible query
# counts on that stream (every seed has it, so it gets an interval); one seed's own last
# visible query (a count only that seed has, so a single-seed row)
FIXED, COMMON_FINAL, SINGLE_SEED = "fixed", "common_final", "final_single_seed"


def label_checkpoints(p: Profile, rows: Sequence[dict[str, Any]]) -> None:
    """Set each A1/A2 row's ``checkpoint`` label (rows already labelled keep theirs)."""
    last: dict[tuple[Any, ...], int] = {}
    for r in rows:
        k = (r["seed"], r["workload"], r["fetch_policy"], r["variant"])
        last[k] = max(last.get(k, 0), r["queries"])
    for r in rows:
        if "checkpoint" not in r:
            final = last[(r["seed"], r["workload"], r["fetch_policy"], r["variant"])]
            fixed = r["queries"] in p.a1_checkpoints or r["queries"] != final
            r["checkpoint"] = FIXED if fixed else SINGLE_SEED


def summary_of(name: str, rows: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """An attack's summary rows. Single-seed A1/A2 rows are summarised per seed."""
    keys = SUMMARY_KEYS[name]
    if "checkpoint" not in keys:
        return summarise(rows, keys)
    pooled = [r for r in rows if r.get("checkpoint") != SINGLE_SEED]
    single = [r for r in rows if r.get("checkpoint") == SINGLE_SEED]
    return summarise(pooled, keys) + summarise(single, (*keys, "seed"))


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


def stream_workload(p: Profile, s: Stream) -> str:
    """The profile's workload name of an A1/A2 stream."""
    assert s.workload is not None
    return next(w for w in p.a1_workloads if workload_from(w, 1, 0, 256).name == s.workload.name)


def a1a2_stream(
    p: Profile,
    seed: int,
    s: Stream,
    folder: Path,
    priors: dict[tuple[str, str], A2Prior],
    checkpoints: Sequence[int] | None = None,
) -> dict[str, Any]:
    """A1 and A2 on one stream of a cached A1/A2 trace, scored at ``checkpoints`` (default:
    the profile's fixed checkpoints and the stream's last visible query)."""
    wl = stream_workload(p, s)
    labels = {"seed": seed, "workload": wl, "fetch_policy": s.fetch_policy, "variant": _variant(s)}
    base = folder / s.name
    view = load_cloud_view(base / "adversary" / "cloud")
    truth = score.load_ground_truth(base / "ground_truth")
    if checkpoints is None:
        checkpoints = (*p.a1_checkpoints, len(view.queries))
    a1 = run_a1(view, A1Prior(), tuple(sorted(set(checkpoints))), p.a1_time_cap_s)
    own = score.score_ownership(a1.ownership, truth)
    own.pop("mismatched", None)
    a1_rows = [{**labels, **r, "indexes_capped": len(a1.capped)} for r in score.score_a1(a1, truth)]
    a2_rows = []
    if labels["variant"] == "main":
        for prior_name in ("matched", "mismatched"):
            prior = priors[(wl, prior_name)]
            for est in ESTIMATORS:
                for r in score.score_a2(run_a2(a1, prior, est), truth, prior_name):
                    a2_rows.append({**labels, **r})
    return {
        "A1": a1_rows,
        "A2": a2_rows,
        "A1_ownership": {**labels, **own},
        "capped": a1.capped,
        "visible": len(view.queries),
    }


def run_a1a2(p: Profile, seed: int, work: Path, traces: Path) -> dict[str, Any]:
    settings = SimSettings(rows=p.a1_grid, cols=p.a1_grid, vehicles=p.a1_vehicles, seed=seed)
    cfg = Config(n_min=p.a1_nk[0], k_min=p.a1_nk[1])
    streams = a1_streams(p, seed)
    spec = {
        "kind": "A1A2", "cfg": cfg, "settings": settings, "seconds": p.a1_seconds,
        "queries": p.a1_queries, "seed": seed, "mode": p.mode,
        "streams": stream_specs(streams, p.a1_queries, seed * 100 + 1),
    }  # fmt: skip
    folder = trace(
        traces,
        spec,
        lambda out: run_phase2(
            out, cfg, settings, p.a1_seconds, p.a1_queries, seed, streams=streams, mode=p.mode
        ),
    )
    priors: dict[tuple[str, str], A2Prior] = {}
    speeds = publicdata.simulated_speeds(settings, p.prior_seconds, seed + 1000, work)
    for wl in p.a1_workloads:
        priors[(wl, "matched")] = publicdata.matched_prior_from(speeds, seed + 1000, wl)
        priors[(wl, "mismatched")] = publicdata.mismatched_prior(seed + 2000, wl)
    a1_rows, a2_rows, own_rows = [], [], []
    capped: dict[str, Any] = {}
    for s in streams:
        got = a1a2_stream(p, seed, s, folder, priors)
        a1_rows += got["A1"]
        a2_rows += got["A2"]
        own_rows.append(got["A1_ownership"])
        if got["capped"]:
            capped[s.name] = got["capped"]
        progress(f"  A1/A2 seed {seed} {s.name}: {got['visible']} visible queries")
    meta = {
        "a2_priors": {
            str(seed): {f"{wl}/{name}": pr.to_metadata() for (wl, name), pr in priors.items()}
        },
        "a1_capped": {str(seed): capped},
        "traces": {f"A1A2/{seed}": cache.manifest(folder)},
    }
    return {"A1": a1_rows, "A2": a2_rows, "A1_ownership": own_rows, "meta": meta}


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


def indexing(truth: score.Truth) -> dict[str, float]:
    """How long each record waited at the PCS before it was indexed: from its arrival (the
    PCS's directory got it) to the first index holding it; and how many were never indexed by
    the end of the run (still buffered)."""
    first: dict[str, float] = {}
    for idx in truth.raw.get("indexes", []):
        for rid in idx.get("rids", ()):
            first[rid] = min(first.get(rid, math.inf), float(idx["first_seen"]))
    delays: list[float] = []
    unindexed = 0
    for r in truth.raw.get("records", []):
        if r.get("cause") != "insert":
            continue
        t = first.get(r["rid"])
        if t is None:
            unindexed += 1
        else:
            delays.append(t - float(r["valid_from"]))
    out: dict[str, float] = {
        "records": float(len(delays) + unindexed),
        "indexed": float(len(delays)),
        "unindexed_at_end": float(unindexed),
        "unindexed_share": unindexed / (len(delays) + unindexed) if delays or unindexed else 0.0,
    }
    qs = (("p10", 10), ("p25", 25), ("median", 50), ("p75", 75), ("p90", 90), ("p99", 99))
    for name, q in qs:
        out[f"delay_{name}_s"] = float(np.percentile(delays, q)) if delays else math.nan
    out["delay_mean_s"] = float(np.mean(delays)) if delays else math.nan
    out["delay_max_s"] = max(delays) if delays else math.nan
    return out


def a3_public(p: Profile, settings: SimSettings, seed: int, work: Path) -> dict[str, Any]:
    """A3's public calibration data from an independent simulation (seed + 3000): the speed
    table, the per-road speeding rates, the fitted baseline P(speeding | road, m)
    (SPEC-QUESTION 95) and, for the upper bound, the speed histogram per road type."""
    visits = publicdata.simulated_visit_reports(
        settings, p.prior_seconds, seed + 3000, work / f"cal{seed}"
    )
    calib = [(speed, road) for _, _, speed, road, _ in visits]
    hist: dict[str, list[float]] = {}
    for key in ("urban", "highway", "rare"):
        counts = (
            np.bincount([sp for sp, road in calib if key == "rare" or road == key], minlength=256)[
                :256
            ].astype(float)
            + 1e-3
        )
        hist[key] = list(counts / counts.sum())
    return {
        "calib": calib,
        "rates": publicdata.road_speeding_rates(calib),
        "tables": publicdata.speeding_by_m(visits, settings.report_interval_s, sampler.WINDOW_S),
        "hist": hist,
    }


def a3_stream_rows(
    p: Profile,
    seed: int,
    nk: tuple[int, int],
    s: Stream,
    labels: dict[str, Any],
    view: Any,
    truth: score.Truth,
    public: dict[str, Any],
    settings: SimSettings,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """A3 on one stream of one (n_min, k_min) under both speeding definitions: the attack, the
    fitted baseline and the upper bound, scored."""
    assert s.workload is not None
    wl = next(w for w in p.a3_workloads if workload_from(w, 1, 0, 256).name == s.workload.name)
    thresholds = LIMIT_THRESHOLDS if wl == "realistic_limits" else ()
    prior = A2Prior(
        speed_quantiles=publicdata.quantile_table([v for v, _ in public["calib"]]),
        prior_source=f"matched: independent simulation, seed {seed + 3000}",
        workload_shape=f"{publicdata.WORKLOAD_SHAPE}; workload {wl}",
        workload_touch_profile=publicdata.touch_profile(wl, seed + 4000),
    )
    a1 = run_a1(view, A1Prior(), (len(view.queries),), p.a1_time_cap_s, vehicle.MIN_ORDERED)
    at = view.queries[-1].time
    rows: list[dict[str, Any]] = []
    bal_rows: list[dict[str, Any]] = []
    granted: list[str] = []
    for definition in ("limit", "rare"):
        targets, balance = sampler.sample_targets(
            truth, p.a3_targets, seed + 5, prior, settings.report_interval_s, nk[0], nk[1], at,
            public["rates"], thresholds, definition=definition, speeding_tables=public["tables"],
        )  # fmt: skip
        bal_rows.append({**labels, "definition": definition, **balance})
        if not targets:
            continue
        decisions = run_a3(view, a1, sampler.attack_inputs(targets))
        upper = sampler.upper_bound(
            truth, view, targets, public["hist"], live_only=s.fetch_policy == "live_only"
        )
        for r in score.score_a3(
            decisions, [t.speeding for t in targets], [t.area_class for t in targets], upper
        ):
            rows.append({**labels, "definition": definition, **r, "indexes_capped": len(a1.capped)})
        granted = granted or sorted(asdict(targets[0].prior))
    return rows, bal_rows, granted


def run_a3_area(p: Profile, seed: int, area: str, work: Path, traces: Path) -> dict[str, Any]:
    """One shared run per (area type, seed): a PCS per (n_min, k_min) fed by the same vehicles
    and RSUs (SPEC-QUESTION 94); each (n_min, k_min) is attacked from its own PCS's traces."""
    grid_side, vehicles, seconds, delta = p.a3_main if area == "main" else p.a3_sparse
    settings = SimSettings(rows=grid_side, cols=grid_side, vehicles=vehicles, seed=seed)
    configs = [
        Config(n_min=n, k_min=k, delta_s=delta, b_max=max(Config().b_max, n)) for n, k in p.a3_nk
    ]
    streams = a3_streams(p, seed)
    spec = {
        "kind": "A3", "area": area, "variants": configs, "settings": settings,
        "seconds": seconds, "queries": p.a3_queries, "seed": seed, "mode": p.mode,
        "streams": stream_specs(streams, p.a3_queries, seed * 100 + 3),
    }  # fmt: skip
    folder = trace(
        traces,
        spec,
        lambda out: run_phase2(
            out,
            configs[0],
            settings,
            seconds,
            p.a3_queries,
            seed,
            streams=streams,
            variants=configs,
            mode=p.mode,
        ),
    )
    public = a3_public(p, settings, seed, work)
    calib, rates = public["calib"], public["rates"]
    a3_rows, balance_rows, vpi_rows, idx_rows, a6a_rows, a6b_rows = [], [], [], [], [], []
    granted: list[str] = []
    for nk, cfg in zip(p.a3_nk, configs, strict=True):
        vfolder = folder / variant_label(cfg)
        setting = {"seed": seed, "n_min": nk[0], "k_min": nk[1], "area_type": area}
        first = score.load_ground_truth(vfolder / streams[0].name / "ground_truth")
        vpi = {**setting, **score.vehicles_per_index_summary(score.vehicles_per_index(first))}
        vpi.update(occupancy(first, settings.report_interval_s))
        vpi_rows.append(vpi)
        skipped = (area, nk[0], nk[1]) in p.a3_skip
        idx_rows.append(
            {**setting, "attacked": not skipped, "reason": "too few indexes" if skipped else "",
             "indexes": vpi.get("indexes", 0), **indexing(first)}
        )  # fmt: skip
        progress(f"  A3 {area} {nk} seed {seed}: vehicles per index {vpi}")
        if skipped:
            continue
        for s in streams:
            assert s.workload is not None
            wl = next(
                w for w in p.a3_workloads if workload_from(w, 1, 0, 256).name == s.workload.name
            )
            prior = A2Prior(
                speed_quantiles=publicdata.quantile_table([v for v, _ in calib]),
                prior_source=f"matched: independent simulation, seed {seed + 3000}",
                workload_shape=f"{publicdata.WORKLOAD_SHAPE}; workload {wl}",
                workload_touch_profile=publicdata.touch_profile(wl, seed + 4000),
            )
            base = vfolder / s.name
            view = load_cloud_view(base / "adversary" / "cloud")
            truth = score.load_ground_truth(base / "ground_truth")
            labels = {
                **setting, "workload": wl, "fetch_policy": s.fetch_policy, "variant": _variant(s)
            }  # fmt: skip
            if not view.queries:
                progress(f"    {s.name}: no query reached the cloud")
                continue
            rows, bal, granted_now = a3_stream_rows(
                p, seed, nk, s, labels, view, truth, public, settings
            )
            a3_rows += rows
            balance_rows += bal
            granted = granted or granted_now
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
    a6c_rows: list[dict[str, Any]] = []
    if area == "main" and reuses_a3(p) and vehicles in p.a6c_fleets:
        # A6c's fleet of this size reads this run's RSU views (they do not depend on n_min)
        source = folder / variant_label(configs[0]) / streams[0].name
        a6c_rows = a6c_rows_of(source, seed, vehicles, f"A3 main run ({seconds:.0f} s)", seconds)
    meta = {
        "a3_rates": {f"{seed}/{area}": rates},
        "a3_granted_fields": granted,
        "traces": {f"A3/{seed}/{area}": cache.manifest(folder)},
    }
    return {
        "A3": a3_rows, "A3_balance": balance_rows, "A3_vehicles_per_index": vpi_rows,
        "A3_indexing": idx_rows, "A6a": a6a_rows, "A6b": a6b_rows, "A6c": a6c_rows,
        "meta": meta,
    }  # fmt: skip


def reuses_a3(p: Profile) -> bool:
    """A6c's largest fleet reads the A3 main run when the grid and fleet are the same."""
    return p.a6c_grid == p.a3_main[0] and p.a3_main[1] in p.a6c_fleets


def a6c_rows_of(
    folder: Path, seed: int, fleet: int, source: str, seconds: float
) -> list[dict[str, Any]]:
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
            "source": source,
            "seconds": seconds,
            "pairs": len(pairs),
            "links": int(total),
            "accuracy": right / total if total else math.nan,
            "random_baseline": rand / total if total else math.nan,
            "advantage": (right - rand) / total if total else math.nan,
        }
    ]


def run_a6c_fleet(p: Profile, seed: int, fleet: int, traces: Path) -> dict[str, Any]:
    settings = SimSettings(rows=p.a6c_grid, cols=p.a6c_grid, vehicles=fleet, seed=seed)
    spec = {"kind": "A6c", "cfg": Config(), "settings": settings, "seconds": p.a6c_seconds,
            "queries": 10, "seed": seed, "mode": p.mode}  # fmt: skip
    folder = trace(
        traces,
        spec,
        lambda out: run_phase2(out, Config(), settings, p.a6c_seconds, 10, seed, mode=p.mode),
    )
    rows = a6c_rows_of(folder, seed, fleet, "own run", p.a6c_seconds)
    return {"A6c": rows, "meta": {"traces": {f"A6c/{seed}/{fleet}": cache.manifest(folder)}}}


def task_key(task: tuple[str, str, int, Any]) -> str:
    """A finished task's cache key: the task, the profile's settings and the source of the
    whole package (attacks included), so any code or setting change runs it again."""
    kind, profile, seed, extra = task
    h = hashlib.sha256()
    h.update(json.dumps([kind, seed, extra, asdict(PROFILES[profile])], default=str).encode())
    for path in sorted(cache.PACKAGE.rglob("*.py")):
        h.update(str(path.relative_to(cache.PACKAGE)).encode())
        h.update(path.read_bytes())
    return f"{kind}_{seed}_{extra}_{h.hexdigest()[:16]}"


def cached_task(
    task: tuple[str, str, int, Any], work: str, traces: str, results: str
) -> dict[str, Any]:
    """A task's result from the result cache, or run it and keep the result there."""
    path = Path(results) / f"{task_key(task)}.json"
    if path.exists():
        progress(f"  {task[0]} seed {task[2]} {task[3] or ''}: cached result")
        data: dict[str, Any] = json.loads(path.read_text())
        return data
    result = run_task(task, work, traces)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".partial")
    tmp.write_text(json.dumps(result, default=str))
    tmp.replace(path)
    return result


def schedule(
    jobs: Sequence[tuple[str, str, int, Any]],
    workers: int,
    a1_parallel: int,
    run: Any,
) -> list[dict[str, Any]]:
    """Run the jobs on ``workers`` processes, in order, never more than ``a1_parallel`` A1/A2
    jobs at once (an A1/A2 job waits for a slot; the others go ahead of it). Results are in
    the jobs' order."""
    results: dict[int, dict[str, Any]] = {}
    ctx = multiprocessing.get_context("forkserver")
    with ProcessPoolExecutor(max_workers=workers, mp_context=ctx) as pool:
        waiting = list(enumerate(jobs))
        running: dict[Any, tuple[int, str]] = {}
        while waiting or running:
            a1_now = sum(1 for _, kind in running.values() if kind == "A1")
            while len(running) < workers:
                pick = next(
                    (k for k, (_, t) in enumerate(waiting) if t[0] != "A1" or a1_now < a1_parallel),
                    None,
                )
                if pick is None:
                    break
                i, t = waiting.pop(pick)
                running[pool.submit(run, t)] = (i, t[0])
                a1_now += t[0] == "A1"
            done, _ = wait(running, return_when=FIRST_COMPLETED)
            for f in done:
                i, _ = running.pop(f)
                results[i] = f.result()
    return [results[i] for i in range(len(jobs))]


def run_task(task: tuple[str, str, int, Any], work: str, traces: str) -> dict[str, Any]:
    """One unit of work, in a worker process: ("A1", profile, seed, None), ("A3", profile,
    seed, area) or ("A6c", profile, seed, fleet)."""
    kind, profile, seed, extra = task
    p = PROFILES[profile]
    started = time.time()
    if kind == "A1":
        result = run_a1a2(p, seed, Path(work), Path(traces))
    elif kind == "A3":
        result = run_a3_area(p, seed, extra, Path(work), Path(traces))
    else:
        result = run_a6c_fleet(p, seed, extra, Path(traces))
    took = round(time.time() - started, 1)
    result["meta"].setdefault("task_seconds", {})[f"{kind}/{seed}/{extra}"] = took
    progress(f"  done {kind} seed {seed} {extra or ''} in {took / 60:.1f} min")
    return result


def merge_meta(into: dict[str, Any], add: dict[str, Any]) -> None:
    for k, v in add.items():
        if isinstance(v, dict) and isinstance(into.get(k), dict):
            merge_meta(into[k], v)
        elif k not in into or not into[k]:
            into[k] = v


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
    ("A3_indexing", "A3: time to indexing, and records unindexed at the end",
     ["n_min", "k_min", "area_type", "reason"],
     ["indexes", "delay_median_s", "delay_p90_s", "delay_p99_s", "delay_max_s",
      "unindexed_at_end", "unindexed_share"]),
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
            f"{meta.get('git_commit')}. Mean ± 95% confidence interval (Student t) over seeds; "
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


def tasks(p: Profile, only: set[str]) -> list[tuple[str, str, int, Any]]:
    """The work, largest first (A3 main runs, then A1/A2, then the rest)."""
    out: list[tuple[str, str, int, Any]] = []
    if "A3" in only:
        out += [("A3", p.name, s, "main") for s in p.seeds]
    if "A1" in only:
        out += [("A1", p.name, s, None) for s in p.a1_seeds]
    if "A3" in only:
        out += [("A3", p.name, s, "sparse") for s in p.seeds]
    if "A6" in only:
        fleets = [f for f in p.a6c_fleets if not (reuses_a3(p) and f == p.a3_main[1])]
        if not reuses_a3(p) or "A3" not in only:
            fleets = list(p.a6c_fleets)
        out += [("A6c", p.name, s, f) for s in p.seeds for f in fleets]
    return out


def estimate(p: Profile) -> dict[str, Any]:
    a1_streams_n = len(p.a1_workloads) * len(POLICIES) + 2 * len(p.a1_variant_workloads)
    a3_streams_n = len(p.a3_workloads) * (len(POLICIES) + 1)
    return {
        "profile": p.name,
        "mode": p.mode,
        "workers": p.workers,
        "seeds": len(p.seeds),
        "a1_seeds": len(p.a1_seeds),
        "a1_simulations": len(p.a1_seeds),
        "a1_streams_per_simulation": a1_streams_n,
        "a1_queries_asked_total": len(p.a1_seeds) * a1_streams_n * p.a1_queries,
        "a1_simulated_seconds_each": p.a1_seconds,
        "a3_simulations": len(p.seeds) * 2,
        "a3_pcs_per_simulation": len(p.a3_nk),
        "a3_streams_per_pcs": a3_streams_n,
        "a3_queries_asked_total": len(p.seeds) * 2 * len(p.a3_nk) * a3_streams_n * p.a3_queries,
        "a3_simulated_seconds": {"main": p.a3_main[2], "sparse": p.a3_sparse[2]},
        "a3_not_attacked": [list(s) for s in p.a3_skip],
        "a6c_simulations": len([t for t in tasks(p, {"A6"} | {"A3"}) if t[0] == "A6c"]),
        "a6c_reuses_a3_main": reuses_a3(p),
        "a1_parallel": p.a1_parallel,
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
    ap.add_argument("--workers", type=int, help="worker processes (default: the profile's)")
    ap.add_argument(
        "--task",
        help="run one task only and keep its result in the result cache, e.g. A1:1, A3:2:main "
        "or A6c:3:10 (no summaries are written)",
    )
    args = ap.parse_args(argv)
    if args.estimate:
        print(json.dumps(estimate(FULL), indent=2))
        return 0
    p = QUICK if args.quick else FULL
    out = Path(args.out)
    work = Path(args.work_dir) if args.work_dir else out / "tmp"
    traces = Path(args.traces) if args.traces else out / "traces"
    store = out / "task_results"
    work.mkdir(parents=True, exist_ok=True)
    if args.task:
        kind, seed, *rest = args.task.split(":")
        extra: Any = rest[0] if rest else None
        if kind == "A6c" and extra is not None:
            extra = int(extra)
        cached_task((kind, p.name, int(seed), extra), str(work), str(traces), str(store))
        return 0
    only = {x.strip().upper() for x in args.only.split(",")}
    workers = args.workers or p.workers
    started = time.time()
    common = {
        "started": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(started)),
        "profile": p.name,
        "trace_mode": p.mode,
        "workers": workers,
        "git_commit": git_commit(),
        "python": platform.python_version(),
        "machine": platform.platform(),
        "settings": asdict(p),
        "notes": [NO_DELETES],
        "ci95": "half-width of a 95% confidence interval over seeds: Student t, n - 1 degrees",
    }
    jobs = tasks(p, only)
    progress(f"{len(jobs)} tasks on {workers} worker(s), trace mode {p.mode}")
    run = functools.partial(cached_task, work=str(work), traces=str(traces), results=str(store))
    results = schedule(jobs, workers, p.a1_parallel, run) if workers > 1 else [run(t) for t in jobs]
    rows: dict[str, list[dict[str, Any]]] = {}
    meta: dict[str, Any] = {}
    for r in results:
        for name, got in r.items():
            if name != "meta":
                rows.setdefault(name, []).extend(got)
        merge_meta(meta, r["meta"])

    def finish(name: str, extra: dict[str, Any], seeds: Sequence[int]) -> None:
        got = rows.get(name, [])
        write_rows(out / f"{name}.csv", got)
        write_rows(out / f"{name}_summary.csv", summary_of(name, got))
        body = {**common, "seeds": list(seeds), **extra, "attack": name,
                "runtime_s": round(time.time() - started, 1)}  # fmt: skip
        (out / f"{name}.json").write_text(json.dumps(body, indent=2, default=str) + "\n")

    traces_meta = meta.get("traces", {})
    if "A1" in only:
        a1meta = {
            "granted_A1": A1Prior().to_metadata(),
            "a2_priors": meta.get("a2_priors", {}),
            "a1_time_cap_s": p.a1_time_cap_s,
            "a1_capped": meta.get("a1_capped", {}),
            "workloads": list(p.a1_workloads),
            "limit_thresholds": list(LIMIT_THRESHOLDS),
            "checkpoint_note": "queries = queries the cloud saw (#83), queries_asked alongside; "
            "checkpoint = 'fixed' (a fixed count), 'common_final' (every seed's, see "
            "common_final) or 'final_single_seed' (one seed's own last visible query)",
            "traces": {k: v for k, v in traces_meta.items() if k.startswith("A1A2/")},
        }
        if len(p.a1_seeds) > 1:
            from rangesse.attacks import a1final  # imports this module

            folders = {s: traces / traces_meta[f"A1A2/{s}"]["key"] for s in p.a1_seeds}
            a1meta.update(
                a1final.add_common_final(p, rows, meta.get("a2_priors", {}), folders, workers)
            )
        else:
            label_checkpoints(p, rows.get("A1", []))
            label_checkpoints(p, rows.get("A2", []))
        finish("A1", a1meta, p.a1_seeds)
        finish("A1_ownership", {}, p.a1_seeds)
        finish("A2", a1meta, p.a1_seeds)
    if "A3" in only:
        a3meta = {
            "limit_thresholds": list(LIMIT_THRESHOLDS),
            "speeding": "over the posted limit (50 km/h urban, 100 km/h highway); variant "
            "'rare': >= 100 km/h",
            "a3_rates": meta.get("a3_rates", {}),
            "a3_granted_fields": meta.get("a3_granted_fields", []),
            "a1_time_cap_s": p.a1_time_cap_s,
            "not_attacked": {f"{a}/{n}/{k}": "too few indexes" for a, n, k in p.a3_skip},
            "shared_run": "one simulation per (area type, seed) feeds a PCS per (n_min, "
            "k_min); the PCS instances agree on every ack status (checked)",
            "traces": {k: v for k, v in traces_meta.items() if k.startswith("A3/")},
        }
        finish("A3", a3meta, p.seeds)
        finish("A3_balance", {}, p.seeds)
        finish("A3_vehicles_per_index", {}, p.seeds)
        finish("A3_indexing", {
            "note": "delay from a record's arrival at the PCS to the first index holding it; "
            "records still unindexed when the run ended"}, p.seeds)  # fmt: skip
        finish(
            "A6a",
            {"granted": "A6Prior per RSU (rsu_id, position, coverage, roads, neighbours)"},
            p.seeds,
        )
        finish("A6b", {}, p.seeds)
    if "A6" in only:
        finish(
            "A6c",
            {
                "label": "collusion experiment (A §6, A6c)",
                "reuse": "the fleet equal to the A3 main run's reads that run's RSU views"
                if reuses_a3(p)
                else "",
                "traces": {k: v for k, v in traces_meta.items() if k.startswith(("A6c/", "A3/"))},
            },
            p.seeds,
        )
    (out / "task_seconds.json").write_text(
        json.dumps(meta.get("task_seconds", {}), indent=2) + "\n"
    )
    shutil.rmtree(work, ignore_errors=True)
    progress(f"done in {(time.time() - started) / 60:.1f} min; results in {out}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
