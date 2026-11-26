"""A2 (docs/ATTACKS.md §4, AT-M2): quantile matching, orientation, priors and baselines; the
hybrid order (#82, #84); and the A1 additions of AT-M2 (#83, queries asked)."""

from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np
import pytest

from rangesse.attacks import publicdata, score
from rangesse.attacks.order import A1Result, IndexOrder
from rangesse.attacks.ownership import Ownership
from rangesse.attacks.pqtree import PQTree
from rangesse.attacks.prior import A1Prior, A2Prior
from rangesse.attacks.values import (
    high_end_first,
    matched_estimates,
    prior_median,
    prior_speeding_rate,
    quantile,
    run_a2,
)
from rangesse.config import Config
from rangesse.datagen.speeds import generate
from rangesse.eval import trace_export, workloads
from rangesse.sim.simulation import SimSettings


def a1_with(order: list[str], touches: dict[str, int] | None = None, sets: int = 1) -> A1Result:
    """An A1 result holding one index whose hybrid and spectral orders are ``order``."""
    o = IndexOrder(
        index_id="X", records=len(order), sets=sets, pq_applied=sets, pq_dropped=0,
        pq_frontier=order, pq_structure=None, spectral=order, hybrid=order,
        touches=touches or {},
    )  # fmt: skip
    return A1Result(A1Prior(), Ownership(), 1, {1: [o]})


def truth_with(speeds: dict[str, int]) -> score.Truth:
    return score.Truth(speed=speeds, index_rids={"X": frozenset(speeds)}, raw={"queries": []})


def prior_from(values: np.ndarray, source: str = "test") -> A2Prior:
    return A2Prior(publicdata.quantile_table(values), source, publicdata.WORKLOAD_SHAPE)


def sample(n: int, seed: int) -> np.ndarray:
    return np.clip(generate(n, seed=seed).speeds, 0, 255)


def row_of(
    rows: list[dict[str, object]], orientation: str, scope: str = "all"
) -> dict[str, object]:
    return next(r for r in rows if r["orientation"] == orientation and r["scope"] == scope)


def test_quantile_interpolates_the_table() -> None:
    table = (10.0, 20.0, 30.0, 40.0)  # quantiles at 0.125, 0.375, 0.625, 0.875
    assert quantile(table, 0.125) == 10.0 and quantile(table, 0.875) == 40.0
    assert quantile(table, 0.25) == pytest.approx(15.0)
    assert quantile(table, 0.0) == 10.0 and quantile(table, 1.0) == 40.0
    assert matched_estimates(4, table) == [10.0, 20.0, 30.0, 40.0]
    assert prior_median(table) == pytest.approx(25.0)
    assert prior_speeding_rate((50.0, 99.0, 100.0, 120.0)) == 0.5


def test_perfect_order_and_matched_prior_reach_the_quantisation_limit() -> None:
    """With the true order and a prior from the same distribution, the only error left is the
    difference between the sample's order statistics and the prior's quantiles."""
    values = sample(3000, seed=1)
    speeds = {f"r{i:05d}": int(v) for i, v in enumerate(values)}
    true_order = sorted(speeds, key=lambda r: (speeds[r], r))
    prior = prior_from(sample(200_000, seed=2))
    rows = score.score_a2(run_a2(a1_with(true_order), prior), truth_with(speeds), "matched")
    oracle = row_of(rows, "oracle")
    limit = np.mean(np.abs(np.sort(values) - matched_estimates(len(values), prior.speed_quantiles)))
    assert oracle["mae"] == pytest.approx(limit)
    assert float(oracle["mae"]) < 1.5 and float(oracle["within_5"]) > 0.95  # type: ignore[arg-type]
    assert float(oracle["advantage_mae"]) > 10  # type: ignore[arg-type]


def test_baselines_reproduce_the_prior_own_error() -> None:
    """Data drawn from the prior: the median guess has the prior's mean absolute deviation,
    and the speeding baseline's recall is the prior's speeding rate."""
    prior_values = sample(200_000, seed=3)
    values = sample(5000, seed=4)
    speeds = {f"r{i:05d}": int(v) for i, v in enumerate(values)}
    prior = prior_from(prior_values)
    rows = score.score_a2(run_a2(a1_with(sorted(speeds)), prior), truth_with(speeds), "matched")
    r = row_of(rows, "oracle")
    expected = float(np.mean(np.abs(prior_values - prior_median(prior.speed_quantiles))))
    assert r["baseline_mae"] == pytest.approx(expected, rel=0.05)
    assert r["baseline_recall"] == prior_speeding_rate(prior.speed_quantiles)
    assert r["baseline_precision"] == pytest.approx(np.mean(values >= 100))
    # A random order is no better than the baseline (A §4: the leakage is what helps)
    assert float(r["mae"]) > float(r["baseline_mae"])  # type: ignore[arg-type]


def test_orientation_oracle_and_heuristic() -> None:
    speeds = {f"r{i}": 10 * i for i in range(10)}
    backwards = sorted(speeds, key=lambda r: -speeds[r])  # high speeds first
    prior = prior_from(np.array([10.0 * i for i in range(10)] * 100))
    # The high end (start) is touched more: the heuristic reverses, and is right
    touches = {r: (5 if speeds[r] >= 50 else 1) for r in speeds}
    assert high_end_first(backwards, touches)
    rows = score.score_a2(run_a2(a1_with(backwards, touches), prior), truth_with(speeds), "m")
    assert row_of(rows, "oracle")["mae"] == row_of(rows, "heuristic")["mae"]
    assert row_of(rows, "heuristic")["heuristic_right"] == 1.0
    # The low end touched more: the heuristic keeps the wrong way round; the oracle does not
    wrong = {r: (5 if speeds[r] < 50 else 1) for r in speeds}
    rows = score.score_a2(run_a2(a1_with(backwards, wrong), prior), truth_with(speeds), "m")
    assert float(row_of(rows, "heuristic")["mae"]) > float(row_of(rows, "oracle")["mae"])  # type: ignore[arg-type]
    assert row_of(rows, "heuristic")["heuristic_right"] == 0.0
    # An untouched index is left out of the touched scope and of the heuristic's score
    rows = score.score_a2(run_a2(a1_with(backwards, {}, sets=0), prior), truth_with(speeds), "m")
    assert not [r for r in rows if r["scope"] == "touched"]
    assert math.isnan(float(row_of(rows, "heuristic")["heuristic_right"]))  # type: ignore[arg-type]


def test_mismatched_prior_differs_and_priors_are_recorded(tmp_path: Path) -> None:
    mismatched = publicdata.mismatched_prior(5)
    settings = SimSettings(rows=2, cols=2, vehicles=6)
    matched = publicdata.matched_prior(settings, 300.0, 9, tmp_path / "w")
    assert "seed 9" in matched.prior_source and "mismatched" in mismatched.prior_source
    for p in (matched, mismatched):
        q = p.speed_quantiles
        assert len(q) == publicdata.TABLE and list(q) == sorted(q)
    assert prior_median(mismatched.speed_quantiles) > prior_median(matched.speed_quantiles) + 10
    # The matched prior is a fresh simulation: another seed gives other speeds
    assert publicdata.simulated_speeds(settings, 300.0, 9, tmp_path / "a") != (
        publicdata.simulated_speeds(settings, 300.0, 10, tmp_path / "b")
    )
    meta = matched.to_metadata()
    assert meta["granted"]["prior_source"] == matched.prior_source


# --- Hybrid order (#82, #84) ------------------------------------------------------------------


def test_hybrid_frontier_keeps_the_tree_and_follows_positions() -> None:
    t = PQTree(range(6))
    for s in ({0, 1}, {1, 2}, {3, 4, 5}):
        assert t.reduce(s)
    position = {0: 5.0, 1: 4.0, 2: 3.0, 3: 0.0, 4: 2.0, 5: 1.0}
    hybrid = t.frontier(position)
    assert tuple(hybrid) in set(t.orders())  # every constraint kept
    # P-node children by mean position, and the Q-node (0, 1, 2) turned to follow it
    assert hybrid == [3, 5, 4, 2, 1, 0]
    # Without positions, the neutral layout
    assert t.frontier() != hybrid


def test_hybrid_of_an_unconstrained_tree_is_the_position_order() -> None:
    t = PQTree("abcd")
    assert t.frontier({"a": 3, "b": 1, "c": 0, "d": 2}) == ["c", "b", "d", "a"]


# --- A1 additions: no past windows (#83), queries asked -------------------------------------


@pytest.fixture(scope="module")
def two_runs(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    base = tmp_path_factory.mktemp("windows")
    cfg = Config(n_min=4, k_min=2, b_max=32, fetch_policy="live_only")
    w = workloads.uniform(40, seed=3)
    settings = SimSettings(rows=2, cols=2, vehicles=6, seed=5)
    trace_export.run_phase2(base / "main", cfg, settings, 300.0, 0, 6, w)
    trace_export.run_phase2(base / "nopast", cfg, settings, 300.0, 0, 6, w, past_windows=False)
    return base / "main", base / "nopast"


def test_no_past_windows_changes_only_the_windows(two_runs: tuple[Path, Path]) -> None:
    main, nopast = (
        json.loads((p / "ground_truth" / "ground_truth.json").read_text()) for p in two_runs
    )
    assert nopast["run"]["past_windows"] is False and main["run"]["past_windows"] is True
    assert all(q["t2"] is None and q["rsus_read"] for q in nopast["queries"])
    assert any(q["t2"] is not None for q in main["queries"])
    keep = ("lo", "hi", "lat", "lon", "r_m")
    assert [[q[k] for k in keep] for q in main["queries"]] == [
        [q[k] for k in keep] for q in nopast["queries"]
    ]


def test_checkpoints_record_queries_asked(two_runs: tuple[Path, Path]) -> None:
    from rangesse.attacks.order import run_a1
    from rangesse.attacks.views import load_cloud_view

    main = two_runs[0]
    view = load_cloud_view(main / "adversary" / "cloud")
    truth = score.load_ground_truth(main / "ground_truth")
    rows = score.score_a1(run_a1(view, A1Prior(), checkpoints=(5, 10, 20)), truth)
    assert rows
    for r in rows:
        assert r["queries_asked"] is not None and r["queries_asked"] >= r["queries"]
    assert [r["queries_asked"] for r in rows] == sorted(r["queries_asked"] for r in rows)


def test_quantile_table_positions() -> None:
    """Entry j is the sample's quantile at (j + 0.5) / size."""
    table = publicdata.quantile_table(np.arange(1000), size=10)
    assert table == pytest.approx(tuple(np.quantile(np.arange(1000), (np.arange(10) + 0.5) / 10)))
    assert table[0] == pytest.approx(49.95) and table[-1] == pytest.approx(949.05)


def test_mismatched_prior_has_another_road_mix() -> None:
    """More highway traffic than the generator's default mix, not only a skew."""
    mismatched = np.array(publicdata.mismatched_prior(5).speed_quantiles)
    default = np.clip(generate(200_000, seed=5, skew=publicdata.MISMATCHED_SKEW).speeds, 0, 255)
    assert np.mean(mismatched >= 80) > np.mean(default >= 80) + 0.1
