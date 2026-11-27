"""AT-M4: the runner's --quick smoke test and output conventions (docs/ATTACKS.md §8); the
multi-stream export (#92); per-road speeding and c by threshold rank (#88, #91); occupancy and
vehicles per index (#93)."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from rangesse.attacks import runner, sampler, score
from rangesse.attacks.order import A1Result, IndexOrder
from rangesse.attacks.ownership import Ownership
from rangesse.attacks.prior import A1Prior
from rangesse.attacks.publicdata import road_speeding_rates
from rangesse.attacks.vehicle import _Evidence
from rangesse.attacks.views import CloudView, Query
from rangesse.config import Config
from rangesse.eval import trace_export
from rangesse.eval.trace_export import Stream
from rangesse.sim.simulation import SimSettings
from tests.test_attacks_a3_a6 import a3_prior


def rows(path: Path) -> list[dict[str, str]]:
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


@pytest.fixture(scope="module")
def quick(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("attacks")
    assert runner.main(["--quick", "--out", str(out)]) == 0
    return out


def test_quick_writes_every_attack(quick: Path) -> None:
    for name in ("A1", "A1_ownership", "A2", "A3", "A3_balance", "A3_vehicles_per_index",
                 "A3_indexing", "A6a", "A6b", "A6c"):  # fmt: skip
        assert (quick / f"{name}.csv").exists() and (quick / f"{name}_summary.csv").exists()
        meta = json.loads((quick / f"{name}.json").read_text())
        assert meta["profile"] == "quick" and meta["seeds"] == [1, 2]
        assert meta["trace_mode"] == "real" and meta["workers"] == 2
        assert "git_commit" in meta and "runtime_s" in meta and "settings" in meta
        assert runner.NO_DELETES in meta["notes"]
    assert not (quick / "tmp").exists()  # traces are scratch, removed


def test_quick_results_follow_section_8(quick: Path) -> None:
    a1 = rows(quick / "A1.csv")
    assert a1 and {r["seed"] for r in a1} == {"1", "2"}
    assert {"baseline_tau", "advantage_pq", "queries_asked"} <= set(a1[0])
    assert {r["variant"] for r in a1} >= {"main", "no_past_windows", "scoped_route"}
    summary = rows(quick / "A1_summary.csv")
    assert summary and "tau_pq_ci95" in summary[0]
    assert all(r["seed"] == "" for r in summary if r["checkpoint"] != runner.SINGLE_SEED)
    a2 = rows(quick / "A2.csv")
    assert {r["estimator"] for r in a2} == {"interval", "naive", "spectral"}
    assert {r["orientation"] for r in a2} == {"oracle", "workload_fit", "naive_rule"}
    assert {r["prior"] for r in a2} == {"matched", "mismatched"}
    meta = json.loads((quick / "A2.json").read_text())
    granted = meta["a2_priors"]["1"]["realistic_limits/matched"]["granted"]
    assert set(granted) == {"speed_quantiles", "prior_source", "workload_shape",
                            "workload_touch_profile"}  # fmt: skip
    a3 = rows(quick / "A3.csv")
    assert {r["definition"] for r in a3} == {"limit", "rare"}
    assert {r["area_type"] for r in a3} == {"main", "sparse"}
    assert {"upper_accuracy", "upper_auc", "baseline_auc", "advantage"} <= set(a3[0])
    assert not any("confident_negative" in c for c in a3[0])
    a3meta = json.loads((quick / "A3.json").read_text())
    assert a3meta["limit_thresholds"] == [50, 100, 110, 120]
    assert "road_speeding_rate" in a3meta["a3_granted_fields"]
    vpi = rows(quick / "A3_vehicles_per_index.csv")
    assert {(r["n_min"], r["area_type"]) for r in vpi} == {
        ("1", "main"), ("16", "main"), ("1", "sparse"), ("16", "sparse"),
    }  # fmt: skip
    assert all(int(r["min"]) >= int(r["k_min"]) for r in vpi if r["k_min"] != "1")
    bal = rows(quick / "A3_balance.csv")
    assert "natural_record_speeding_rate" in bal[0]
    a6c = rows(quick / "A6c.csv")
    assert all(r["label"] == "collusion experiment" for r in a6c)
    # the fleet equal to the A3 main run's reads that run; the other has its own run
    assert {(r["vehicles"], r["source"]) for r in a6c} == {
        ("4", "own run"),
        ("8", "A3 main run (400 s)"),
    }
    # (16, 3) in sparse areas: reported with its indexing delays, not attacked
    assert ("16", "sparse") not in {(r["n_min"], r["area_type"]) for r in a3}
    idx = {(r["n_min"], r["area_type"]): r for r in rows(quick / "A3_indexing.csv")}
    assert set(idx) == {("1", "main"), ("16", "main"), ("1", "sparse"), ("16", "sparse")}
    assert idx[("16", "sparse")]["reason"] == "too few indexes"
    assert idx[("1", "main")]["attacked"] == "True" and idx[("1", "main")]["reason"] == ""
    assert {"delay_median_s", "unindexed_at_end", "unindexed_share"} <= set(idx[("1", "main")])
    a1meta = json.loads((quick / "A1.json").read_text())
    assert a1meta["a1_time_cap_s"] == 30.0 and "a1_capped" in a1meta
    assert a1meta["seeds"] == [1, 2] and a1meta["traces"]
    assert (quick / "task_seconds.json").exists()
    a6b = rows(quick / "A6b.csv")
    assert a6b and all(r["learnt"] == r["expected"] for r in a6b)


# --- Multi-stream export (#92) ------------------------------------------------------------


def test_streams_share_a_simulation_but_not_their_queries(tmp_path: Path) -> None:
    cfg = Config(n_min=4, k_min=2, b_max=32)
    w = trace_export.workload_from("uniform", 30, 7, 256)
    streams = [
        Stream("a", w, "all_l2"),
        Stream("b", w, "live_only", past_windows=False),
    ]
    settings = SimSettings(rows=2, cols=2, vehicles=6, seed=3)
    trace_export.run_phase2(tmp_path, cfg, settings, 300.0, 30, 9, streams=streams)
    truth = {
        s.name: json.loads((tmp_path / s.name / "ground_truth" / "ground_truth.json").read_text())
        for s in streams
    }
    views = {
        s.name: json.loads(
            (tmp_path / s.name / "adversary" / "cloud" / "adversary_view.json").read_text()
        )
        for s in streams
    }
    # Same simulation: same records and indexes; each its own queries and settings
    assert truth["a"]["records"] == truth["b"]["records"]
    assert [i["index_id"] for i in truth["a"]["indexes"]] == [
        i["index_id"] for i in truth["b"]["indexes"]
    ]
    assert (
        truth["a"]["run"]["fetch_policy"] == "all_l2"
        and truth["b"]["run"]["fetch_policy"] == "live_only"
    )
    assert all(q["t2"] is None for q in truth["b"]["queries"])
    assert views["a"]["public_parameters"]["fetch_policy"] == "all_l2"
    assert views["b"]["public_parameters"]["fetch_policy"] == "live_only"
    # Uploads are shared; no query of the other stream appears, as a query or as an event
    assert views["a"]["events"] == views["b"]["events"]
    assert not any(e["call"] == "search" for v in views.values() for e in v["events"])
    for name in ("a", "b"):
        visible = [q for q in truth[name]["queries"] if q["adversary_query"] is not None]
        assert len(views[name]["queries"]) == len(visible) > 0
    a_times = {q["time"] for q in views["a"]["queries"]}
    assert a_times.isdisjoint(q["time"] for q in views["b"]["queries"])
    # RSU views drop the other stream's fetch_unsent calls
    for name in ("a", "b"):
        reads = sum(1 for q in truth[name]["queries"] if q["rsus_read"] for _ in q["rsus_selected"])
        got = sum(
            1 for d in (tmp_path / name / "adversary").glob("rsu_*")
            for e in json.loads((d / "adversary_view.json").read_text())["events"]
            if e["event"] == "fetch_unsent"
        )  # fmt: skip
        assert got == reads
    # Reports carry the road type (#91)
    assert {r["road"] for r in truth["a"]["reports"]} <= {"urban", "highway"}


# --- Per-road speeding, c by rank (#88, #91) ---------------------------------------------------


def test_speeding_definitions_and_rates() -> None:
    assert sampler.is_speeding(51, "urban", "limit") and not sampler.is_speeding(
        50, "urban", "limit"
    )
    assert sampler.is_speeding(101, "highway", "limit") and not sampler.is_speeding(
        80, "highway", "limit"
    )
    assert sampler.is_speeding(100, "urban", "rare") and not sampler.is_speeding(
        99, "highway", "rare"
    )
    rates = road_speeding_rates([(60, "urban"), (40, "urban"), (110, "highway"), (90, "highway")])
    assert rates == {"urban": 0.5, "highway": 0.5, "rare": 0.25}


def test_speeding_queries_ranked_against_the_limit() -> None:
    """Nested threshold sets of sizes 8 (>= 50) and 4 (>= 100), both holding the top record:
    each query is ranked among the thresholds, and a limit takes the queries at or above it."""
    rx = [f"r{i}" for i in range(10)]
    own = Ownership(owner={"X": set(rx)}, created={"X": 0.0})
    sets = (tuple(rx[2:]), tuple(rx[6:]))
    queries = tuple(Query(i, float(i), ("X",), (), s, ()) for i, s in enumerate(sets))
    touches = {r: sum(r in s for s in sets) for r in rx}
    o = IndexOrder(
        index_id="X", records=10, sets=2, pq_applied=2, pq_dropped=0, pq_frontier=rx,
        pq_structure=None, spectral=rx, hybrid=rx,
        hybrid_span={r: (k, k) for k, r in enumerate(rx)}, touches=touches,
    )  # fmt: skip
    a1 = A1Result(A1Prior(), own, 2, {2: [o]})
    ev = _Evidence(CloudView({}, queries, ()), a1, a3_prior(("X",), 50.0))
    assert ev.flagged(50, (50, 100, 110, 120))["X"] == set(rx[2:])  # >= 50 and >= 100 sets
    assert ev.flagged(100, (50, 100, 110, 120))["X"] == set(rx[6:])  # the >= 100 set only
    assert ev.flagged(120, (50, 100, 110, 120)) == {}  # no set ranks that high here
    assert ev.flagged(100, ())["X"] == set(rx[2:])  # no thresholds: every anchored set


# --- Occupancy and vehicles per index (#93) ------------------------------------------------


def test_occupancy_and_vehicles_per_index() -> None:
    raw = {
        "records": [
            # region 1: a and b overlap, then c joins both: three present for a while
            *(
                {"rid": f"a{k}", "vid": "a", "region_id": 1, "ts": 5_000 * k, "cause": "insert"}
                for k in range(5)
            ),  # a: 0 to 20 s, one visit
            {"rid": "3", "vid": "b", "region_id": 1, "ts": 5_000, "cause": "insert"},
            {"rid": "4", "vid": "b", "region_id": 1, "ts": 15_000, "cause": "insert"},
            {"rid": "5", "vid": "c", "region_id": 1, "ts": 10_000, "cause": "insert"},
        ],
        "indexes": [{"index_id": "X", "rids": ["a0", "a1", "3"]}, {"index_id": "Y", "rids": ["5"]}],
    }
    truth = score.Truth(speed={}, index_rids={}, raw=raw)
    occ = runner.occupancy(truth, 5.0)
    # a present 0..25 s, b 5..20 s, c 10..15 s: three at once for 5 s of 25 occupied
    assert occ["max_present"] == 3.0 and occ["share_over_2"] == pytest.approx(5 / 25)
    assert score.vehicles_per_index(truth) == [2, 1]
    summary = score.vehicles_per_index_summary([2, 1])
    assert summary["single_vehicle_share"] == 0.5 and summary["at_most_2_share"] == 1.0


def test_estimate_lists_the_planned_work() -> None:
    plan = runner.estimate(runner.FULL)
    assert plan["a3_simulations"] == 10 and plan["a3_pcs_per_simulation"] == 4  # shared runs
    assert plan["seeds"] == 5 and plan["a1_seeds"] == 3
    assert plan["a1_streams_per_simulation"] == 7 * 2 + 2 * 3
    assert plan["mode"] == "leakage_only" and plan["workers"] == 4
    assert plan["a6c_reuses_a3_main"] and plan["a6c_simulations"] == 5 * 2  # 60 reuses A3
    assert plan["a3_not_attacked"] == [["sparse", 64, 5], ["sparse", 256, 10]]
    assert runner.QUICK.mode == "real"  # the real primitives everywhere but --full


def test_summary_mean_and_interval_over_seeds() -> None:
    rows = [
        {"seed": 1, "workload": "w", "tau": 1.0, "n": 10},
        {"seed": 2, "workload": "w", "tau": 3.0, "n": 10},
        {"seed": 1, "workload": "v", "tau": float("nan"), "n": 4},
    ]
    out = {r["workload"]: r for r in runner.summarise(rows, ("workload",))}
    # mean 2; half-width t(0.975, 1) * std (ddof 1) / sqrt(2) = t(0.975, 1) = 12.706
    assert out["w"]["tau"] == 2.0 and out["w"]["tau_ci95"] == pytest.approx(12.7062, abs=1e-3)
    assert out["w"]["seeds"] == 2 and out["w"]["n_ci95"] == 0.0
    assert out["v"]["seeds"] == 1 and out["v"]["n"] == 4.0
    assert out["v"]["tau"] != out["v"]["tau"]  # only NaN: NaN, not 0


# --- Trace cache ------------------------------------------------------------------------------


def test_trace_cache_reuses_gzips_and_records_a_manifest(tmp_path: Path) -> None:
    from rangesse.attacks import cache
    from rangesse.attacks.views import load_cloud_view

    cfg = Config(n_min=4, k_min=2, b_max=32)
    settings = SimSettings(rows=2, cols=2, vehicles=4, seed=2)
    spec = {"kind": "test", "cfg": cfg, "settings": settings, "seconds": 60.0, "seed": 2}
    calls: list[Path] = []

    def generate(out: Path) -> None:
        calls.append(out)
        trace_export.run_phase2(out, cfg, settings, 60.0, 4, 2)

    folder, hit = cache.cached(tmp_path, spec, generate)
    assert not hit and len(calls) == 1
    again, hit = cache.cached(tmp_path, spec, generate)
    assert hit and again == folder and len(calls) == 1  # reused, not generated again
    other, hit = cache.cached(tmp_path, {**spec, "seed": 3}, generate)
    assert not hit and other != folder  # another scenario, another key
    data = [p for p in folder.rglob("*") if p.suffix in (".json", ".jsonl")]
    assert [p.name for p in data] == ["manifest.json"]  # all else gzipped
    assert (folder / "adversary" / "cloud" / "adversary_view.json.gz").exists()
    m = cache.manifest(folder)
    assert m["spec"]["cfg"]["n_min"] == 4 and m["spec"]["settings"]["vehicles"] == 4
    assert m["mode"] == "real" and "git_commit" in m and "generator_fingerprint" in m
    # The loaders read the gzipped files
    assert load_cloud_view(folder / "adversary" / "cloud").public_parameters
    assert score.load_ground_truth(folder / "ground_truth").raw["records"]
    assert not list(tmp_path.glob(".*partial"))  # no partial trace left behind


def test_trace_cache_leaves_nothing_when_generation_fails(tmp_path: Path) -> None:
    from rangesse.attacks import cache

    def broken(out: Path) -> None:
        out.mkdir(parents=True)
        (out / "half.json").write_text("{}")
        raise RuntimeError("interrupted")

    with pytest.raises(RuntimeError):
        cache.cached(tmp_path, {"kind": "broken"}, broken)
    assert list(tmp_path.iterdir()) == []


def test_indexing_delay_and_unindexed_records() -> None:
    raw = {
        "records": [
            {"rid": "a", "cause": "insert", "valid_from": 10.0},
            {"rid": "b", "cause": "insert", "valid_from": 12.0},
            {"rid": "c", "cause": "insert", "valid_from": 15.0},  # never indexed
            {"rid": "a2", "cause": "rekey", "valid_from": 50.0},  # not an arrival
        ],
        "indexes": [
            {"index_id": "X", "rids": ["a", "b"], "first_seen": 20.0},
            {"index_id": "Y", "rids": ["a", "a2"], "first_seen": 60.0},  # a merge: not first
        ],
    }
    got = runner.indexing(score.Truth(speed={}, index_rids={}, raw=raw))
    assert got["records"] == 3 and got["indexed"] == 2 and got["unindexed_at_end"] == 1
    assert got["unindexed_share"] == pytest.approx(1 / 3)
    assert got["delay_max_s"] == 10.0 and got["delay_median_s"] == pytest.approx(9.0)


# --- Scheduling and the result cache -----------------------------------------------------------


def _timed_job(task: tuple[str, str, int, object], log: str) -> dict[str, object]:
    """A stand-in task for the scheduler test: notes when it ran."""
    import time

    start = time.time()
    time.sleep(0.4)
    with open(log, "a") as fh:
        fh.write(f"{task[0]} {start} {time.time()}\n")
    return {"task": list(task)}


def test_schedule_caps_concurrent_a1_tasks(tmp_path: Path) -> None:
    import functools
    import itertools

    log = tmp_path / "log"
    jobs = [("A1", "quick", s, None) for s in (1, 2, 3)] + [
        ("A3", "quick", s, "main") for s in (1, 2, 3)
    ]
    got = runner.schedule(jobs, 3, 1, functools.partial(_timed_job, log=str(log)))
    assert [g["task"] for g in got] == [list(j) for j in jobs]  # results in the jobs' order
    spans = [line.split() for line in log.read_text().splitlines()]
    a1 = sorted((float(a), float(b)) for kind, a, b in spans if kind == "A1")
    assert all(b1 <= a2 + 0.05 for (_, b1), (a2, _) in itertools.pairwise(a1))
    every = sorted((float(a), float(b)) for _, a, b in spans)
    peak = max(sum(1 for a, b in every if a <= t < b) for t, _ in every)
    assert peak <= 3


def test_task_results_are_cached(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[object] = []

    def fake(task: object, work: str, traces: str) -> dict[str, object]:
        calls.append(task)
        return {"A1": [{"seed": 1}], "meta": {}}

    monkeypatch.setattr(runner, "run_task", fake)
    task = ("A1", "quick", 1, None)
    first = runner.cached_task(task, "w", "t", str(tmp_path))
    again = runner.cached_task(task, "w", "t", str(tmp_path))
    assert first == again and len(calls) == 1
    runner.cached_task(("A1", "quick", 2, None), "w", "t", str(tmp_path))
    assert len(calls) == 2  # another task, another key
    assert runner.task_key(task) != runner.task_key(("A1", "full", 1, None))


def test_common_final_checkpoint_pools_every_seed(quick: Path) -> None:
    """Each stream gets a checkpoint every seed reaches (the smallest of the seeds' last visible
    query counts), so its summary rows pool all seeds; each seed's own last count stays as a
    single-seed row; the rerun reproduces the run's own rows at a fixed checkpoint."""
    for name in ("A1", "A2"):
        got = rows(quick / f"{name}.csv")
        assert {r["checkpoint"] for r in got} == {
            runner.FIXED,
            runner.COMMON_FINAL,
            runner.SINGLE_SEED,
        }
        last: dict[tuple[str, ...], dict[str, int]] = {}
        for r in got:  # a seed's last count: its largest checkpoint
            if r["checkpoint"] != runner.COMMON_FINAL:
                per_seed = last.setdefault((r["workload"], r["fetch_policy"], r["variant"]), {})
                per_seed[r["seed"]] = max(per_seed.get(r["seed"], 0), int(r["queries"]))
        for r in got:
            if r["checkpoint"] == runner.COMMON_FINAL:
                per = last[(r["workload"], r["fetch_policy"], r["variant"])]
                assert int(r["queries"]) == min(per.values())
        summary = rows(quick / f"{name}_summary.csv")
        common = [r for r in summary if r["checkpoint"] == runner.COMMON_FINAL]
        single = [r for r in summary if r["checkpoint"] == runner.SINGLE_SEED]
        assert common and all(r["seeds"] == "2" for r in common)
        assert single and all(r["seeds"] == "1" and r["seed"] in ("1", "2") for r in single)
    meta = json.loads((quick / "A1.json").read_text())["common_final"]
    check = meta["reproduction_check"]
    assert check["rows_checked"]["A1"] > 0 and check["rows_checked"]["A2"] > 0
    assert check["rows_differing"] == {"A1": [], "A2": []}


def test_consistency_check_passes_and_catches_gaps(quick: Path, tmp_path: Path) -> None:
    import shutil

    from rangesse.attacks import consistency

    src = consistency.working_tree_source()
    rep = consistency.check(quick, quick / "traces", src, clean_git=False)
    assert rep.ok, [c for c in rep.checks if not c["ok"]]
    # Each kind of damage is caught by the check meant for it
    damages = {
        "row": "CSVs and summaries match the task results",
        "task": "task results: every planned task has its result under its key at the run's commit",
        "summary": "CSVs and summaries match the task results",
        "seed": "expected rows: every (attack, setting, seed) is there",
    }
    for damage, failing in damages.items():
        copy = tmp_path / damage
        shutil.copytree(quick, copy, ignore=shutil.ignore_patterns("traces"))
        if damage == "row":
            lines = (copy / "A3.csv").read_text().splitlines(keepends=True)
            (copy / "A3.csv").write_text("".join(lines[:-1]))
        elif damage == "task":
            next((copy / "task_results").glob("A6c_*.json")).unlink()
        elif damage == "summary":
            text = (copy / "A6c_summary.csv").read_text().splitlines(keepends=True)
            cells = text[1].split(",")
            cells[-1] = "9.9\n"
            (copy / "A6c_summary.csv").write_text(text[0] + ",".join(cells) + "".join(text[2:]))
        else:  # one seed's row of one A3 setting, gone from its task result
            path = next((copy / "task_results").glob("A3_1_main_*.json"))
            data = json.loads(path.read_text())
            data["A3"].pop()
            path.write_text(json.dumps(data))
        bad = consistency.check(copy, quick / "traces", src, clean_git=False)
        assert failing in {c["check"] for c in bad.checks if not c["ok"]}, damage


def test_reproduction_check_reports_a_changed_row() -> None:
    from rangesse.attacks import a1final

    run = [{"seed": 1, "workload": "uniform", "fetch_policy": "all_l2", "variant": "main",
            "queries": 10, "tau_pq": 0.5, "checkpoint": runner.FIXED}]  # fmt: skip
    same = [{**run[0], "checkpoint": "verify"}]
    assert a1final.reproduction_diffs(run, same) == []
    changed = [{**same[0], "tau_pq": 0.6}]
    assert a1final.reproduction_diffs(run, changed) == [
        {"seed": 1, "workload": "uniform", "fetch_policy": "all_l2", "variant": "main",
         "queries": 10}
    ]  # fmt: skip
