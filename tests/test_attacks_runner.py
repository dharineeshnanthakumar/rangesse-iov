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
                 "A6a", "A6b", "A6c"):  # fmt: skip
        assert (quick / f"{name}.csv").exists() and (quick / f"{name}_summary.csv").exists()
        meta = json.loads((quick / f"{name}.json").read_text())
        assert meta["profile"] == "quick" and meta["seeds"] == [1, 2]
        assert "git_commit" in meta and "runtime_s" in meta and "settings" in meta
        assert runner.NO_DELETES in meta["notes"]
    assert not (quick / "tmp").exists()  # traces are scratch, removed


def test_quick_results_follow_section_8(quick: Path) -> None:
    a1 = rows(quick / "A1.csv")
    assert a1 and {r["seed"] for r in a1} == {"1", "2"}
    assert {"baseline_tau", "advantage_pq", "queries_asked"} <= set(a1[0])
    assert {r["variant"] for r in a1} >= {"main", "no_past_windows", "scoped_route"}
    summary = rows(quick / "A1_summary.csv")
    assert summary and "tau_pq_ci95" in summary[0] and "seed" not in summary[0]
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
    assert {"confident_negatives", "confident_negative_error_rate", "advantage"} <= set(a3[0])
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
    assert all(r["label"] == "collusion experiment" for r in rows(quick / "A6c.csv"))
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


def test_c_is_the_anchored_set_matched_to_the_limit() -> None:
    """Nested threshold sets of sizes 8 (>= 50) and 4 (>= 100), both holding the top record."""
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
    assert ev.c_of("X", 50, (50, 100, 110, 120)) == 8
    assert ev.c_of("X", 100, (50, 100, 110, 120)) == 4
    assert ev.c_of("X", 120, (50, 100, 110, 120)) == 4  # fewer sizes than thresholds: the last
    assert ev.c_of("X", 100, ()) == 8  # no thresholds: the largest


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
    assert plan["a3_simulations"] == 40 and plan["seeds"] == 5
    assert plan["a1_streams_per_simulation"] == 7 * 2 + 2 * 3


def test_summary_mean_and_interval_over_seeds() -> None:
    rows = [
        {"seed": 1, "workload": "w", "tau": 1.0, "n": 10},
        {"seed": 2, "workload": "w", "tau": 3.0, "n": 10},
        {"seed": 1, "workload": "v", "tau": float("nan"), "n": 4},
    ]
    out = {r["workload"]: r for r in runner.summarise(rows, ("workload",))}
    # mean 2; half-width 1.96 * std (ddof 1) / sqrt(2) = 1.96 * sqrt(2) / sqrt(2)
    assert out["w"]["tau"] == 2.0 and out["w"]["tau_ci95"] == pytest.approx(1.96)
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
