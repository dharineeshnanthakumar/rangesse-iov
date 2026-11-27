"""A3 and A6 (docs/ATTACKS.md §5, §6, AT-M3): the decision rule and its sanity check, the
target sampler (scoring side, which emits nothing but the prior), A6a's dwell-time estimate on
noise-free visits, A6b's disclosure count and A6c's linking."""

from __future__ import annotations

import dataclasses
import math
from pathlib import Path

import pytest

from rangesse.attacks import publicdata, sampler, score
from rangesse.attacks.order import A1Result, IndexOrder, run_a1
from rangesse.attacks.ownership import Ownership
from rangesse.attacks.prior import A1Prior, A3Prior
from rangesse.attacks.rsu import (
    COLLUSION_LABEL,
    report_interval,
    run_a6a,
    run_a6b,
    run_a6c,
    sessions_of,
    zone_length,
)
from rangesse.attacks.vehicle import hypergeometric_any, run_a3
from rangesse.attacks.views import (
    CloudView,
    Event,
    Query,
    RsuEvent,
    RsuView,
    load_cloud_view,
    load_rsu_view,
)
from rangesse.config import Config
from rangesse.eval import trace_export
from rangesse.sim.simulation import SimSettings

FLAT = tuple([1.0] * 256)
TABLE = tuple(float(v) for v in range(0, 100))  # a prior with no speeding at all


# --- A3 ---------------------------------------------------------------------------------------


def test_hypergeometric() -> None:
    assert hypergeometric_any(10, 0, 3) == 0.0
    assert hypergeometric_any(10, 1, 10) == 1.0  # all of V's records: certain
    assert hypergeometric_any(10, 8, 3) == 1.0  # fewer than m records outside the c
    assert hypergeometric_any(10, 1, 1) == pytest.approx(0.1)
    assert hypergeometric_any(100, 10, 5) == pytest.approx(1 - math.comb(90, 5) / math.comb(100, 5))


def a3_prior(index_ids: tuple[str, ...] | None, presence_s: float) -> A3Prior:
    return A3Prior(
        area="area 1", window_start_s=0.0, window_end_s=300.0, presence_s=presence_s,
        report_interval_s=5.0, n_min=1, k_min=1, speeding_kmh=100, road_speeding_rate=0.0,
        speeding_by_m=(), index_ids=index_ids, speed_quantiles=TABLE, workload_shape="test",
        workload_touch_profile=FLAT, workload_thresholds=(),
    )  # fmt: skip


def single_vehicle_world(
    fetches: list[tuple[str, ...]], index_ids: list[tuple[str, ...]]
) -> tuple[CloudView, A1Result]:
    """Index X holds one vehicle's ten records r0..r9 (r9 the fastest), already ordered; index
    Y another area's records y0..y9. Queries fetch the given sets."""
    rx = [f"r{i}" for i in range(10)]
    ry = [f"y{i}" for i in range(10)]
    own = Ownership(owner={"X": set(rx), "Y": set(ry)}, created={"X": 0.0, "Y": 0.0})
    queries = tuple(
        Query(i, float(i), ids, (), f, ())
        for i, (f, ids) in enumerate(zip(fetches, index_ids, strict=True))
    )
    touches: dict[str, dict[str, int]] = {"X": {}, "Y": {}}
    for f in fetches:
        for r in f:
            idx = "X" if r.startswith("r") else "Y"
            touches[idx][r] = touches[idx].get(r, 0) + 1

    def order(i: str, rids: list[str]) -> IndexOrder:
        return IndexOrder(
            index_id=i, records=10, sets=len(fetches), pq_applied=len(fetches), pq_dropped=0,
            pq_frontier=rids, pq_structure=None, spectral=rids, hybrid=rids,
            hybrid_span={r: (k, k) for k, r in enumerate(rids)}, touches=touches[i],
        )  # fmt: skip

    a1 = A1Result(A1Prior(), own, len(queries), {len(queries): [order("X", rx), order("Y", ry)]})
    uploads = tuple(
        Event(10.0, "put_payloads", None, None, tuple(rids), (), len(rids), None)
        for rids in (rx, ry)
    )  # both indexes' records reach the cloud inside V's window
    return CloudView({"x": 2}, queries, uploads), a1


def test_single_vehicle_index_gives_confident_inferences() -> None:
    """AT-M3 sanity check: at (1, 1), an index holding only V's records, and a threshold query
    whose set reaches the high end: P = 1, confident and correct."""
    view, a1 = single_vehicle_world([("r8", "r9")], [("X",)])
    [d] = run_a3(view, a1, [a3_prior(("X",), presence_s=50.0)])  # m = 10 = n
    assert d.probability == 1.0 and d.guess
    assert d.c == 2 and d.n == 10 and d.m == 10 and d.indexes_known == 1
    assert d.baseline_probability == 0.0  # the prior has no speeding at all
    rows = score.score_a3([d], [True], ["quiet"])
    assert rows[0]["confident_correct_speeding"] == 1.0 and rows[0]["advantage"] == 1.0


def test_no_confident_negatives() -> None:
    """SPEC-QUESTION 96: an empty response is not evidence. A query anchored at Y's high end
    that searched X and fetched nothing from it leaves X's c at 0; there is no confident
    negative, only the index's own evidence (and the decision has no such field)."""
    from rangesse.attacks.vehicle import A3Decision

    assert "confident_negative" not in A3Decision.__dataclass_fields__
    view, a1 = single_vehicle_world([("y8", "y9")], [("Y", "X")])
    [d] = run_a3(view, a1, [a3_prior(("X",), presence_s=50.0)])
    assert d.c == 0 and d.probability == 0.0
    assert "confident_negatives" not in score.score_a3([d], [False], ["quiet"])[0]


def test_records_outside_the_window_do_not_count() -> None:
    """Presence overlap: an index whose records reached the cloud outside V's window (plus the
    batching lag) carries no evidence for V; with none in the window, the baseline decides."""
    view, a1 = single_vehicle_world([("r8", "r9")], [("X",)])
    late = dataclasses.replace(a3_prior(("X",), presence_s=50.0), window_start_s=500.0,
                               window_end_s=800.0)  # fmt: skip
    [d] = run_a3(view, a1, [late])
    assert d.indexes_known == 0 and d.probability == d.baseline_probability


def test_no_known_index_falls_back_to_the_baseline() -> None:
    view, a1 = single_vehicle_world([("r8", "r9")], [("X",)])
    for ids in (None, ("unknown",)):
        [d] = run_a3(view, a1, [a3_prior(ids, presence_s=50.0)])
        assert d.probability == d.baseline_probability and d.indexes_known == 0


def test_auc() -> None:
    assert score.auc([0.9, 0.8, 0.1], [True, True, False]) == 1.0
    assert score.auc([0.1, 0.2, 0.9], [True, True, False]) == 0.0
    assert score.auc([0.5, 0.5], [True, False]) == 0.5
    assert math.isnan(score.auc([0.5], [True]))


# --- Simulation: the sampler, and A3 and A6 end to end ---------------------------------------


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, SimSettings]:
    out = tmp_path_factory.mktemp("a3a6")
    settings = SimSettings(rows=2, cols=2, vehicles=8, seed=6)
    cfg = Config(n_min=4, k_min=2, b_max=32, fetch_policy="live_only")
    w = trace_export.workload_from("realistic_limits", 120, 3, 256)
    trace_export.run_phase2(out, cfg, settings, 600.0, 0, 6, w)
    return out, settings


def test_sampler_emits_only_the_prior(run: tuple[Path, SimSettings]) -> None:
    out, _settings = run
    truth = score.load_ground_truth(out / "ground_truth")
    prior = publicdata.mismatched_prior(1, "realistic")
    at = load_cloud_view(out / "adversary" / "cloud").queries[-1].time
    rates = {"urban": 0.1, "highway": 0.2, "rare": 0.05}
    targets, balance = sampler.sample_targets(truth, 40, 3, prior, 5.0, 4, 2, at, rates, (50, 100))
    assert targets and balance["targets"] == len(targets)
    inputs = sampler.attack_inputs(targets)
    assert all(type(p) is A3Prior for p in inputs)
    vids = {r["vid"] for r in truth.raw["records"] if r.get("vid")}
    for t, p in zip(targets, inputs, strict=True):
        assert p is t.prior
        text = repr(dataclasses.asdict(p))
        assert t.vid not in text and not any(v in text for v in vids)
        assert p.area.startswith("area ") and str(t.region) not in p.area.split()[0]
        assert p.window_end_s - p.window_start_s == sampler.WINDOW_S
        assert 0 < p.presence_s <= sampler.WINDOW_S + p.report_interval_s
        assert p.index_ids  # worst case: given
        # The label is the truth: one of V's records in the area during W is >= 100 or not
        mine = [
            r for r in truth.raw["records"]
            if r.get("vid") == t.vid and r["region_id"] == t.region
            and p.window_start_s <= r["ts"] / 1000 <= p.window_end_s
        ]  # fmt: skip
        road = {(r["vid"], r["seq"]): r["road"] for r in truth.raw["reports"]}
        over = [r["speed"] > sampler.LIMITS[road[(r["vid"], r["seq"])]] for r in mine]
        assert mine and t.speeding == any(over)  # over the posted limit of its road (#88)
        first_road = road[
            (min(mine, key=lambda r: r["ts"])["vid"], min(mine, key=lambda r: r["ts"])["seq"])
        ]
        assert p.speeding_kmh == sampler.LIMITS[first_road]
        assert p.road_speeding_rate == rates[first_road] and p.workload_thresholds == (50, 100)
        times = [r["ts"] / 1000 for r in mine]
        assert p.presence_s == pytest.approx(max(times) - min(times) + p.report_interval_s)
        # The indexes given hold some of the area's records for W, and only that region's
        area = {
            r["rid"] for r in truth.raw["records"]
            if r.get("region_id") == t.region
            and p.window_start_s <= r["ts"] / 1000 <= p.window_end_s
        }  # fmt: skip
        by_id = {i["index_id"]: i for i in truth.raw["indexes"]}
        for i in p.index_ids or ():
            assert by_id[i]["region_id"] == t.region and area & set(by_id[i]["rids"])
    # Without the worst-case knowledge, no index ids
    plain, _ = sampler.sample_targets(
        truth, 10, 3, prior, 5.0, 4, 2, at, rates, (), worst_case=False
    )
    assert all(t.prior.index_ids is None for t in plain)


def test_a3_and_a6_end_to_end(run: tuple[Path, SimSettings]) -> None:
    out, settings = run
    truth = score.load_ground_truth(out / "ground_truth")
    view = load_cloud_view(out / "adversary" / "cloud")
    prior = publicdata.mismatched_prior(1, "realistic")
    a1 = run_a1(view, A1Prior(), checkpoints=(len(view.queries),))
    rates = {"urban": 0.1, "highway": 0.2, "rare": 0.05}
    targets, _ = sampler.sample_targets(
        truth, 30, 3, prior, 5.0, 4, 2, view.queries[-1].time, rates, (50, 100)
    )
    decisions = run_a3(view, a1, sampler.attack_inputs(targets))
    assert len(decisions) == len(targets) and all(0 <= d.probability <= 1 for d in decisions)
    rows = score.score_a3(decisions, [t.speeding for t in targets], [t.area_class for t in targets])
    assert rows[0]["area_class"] == "all" and rows[0]["targets"] == len(targets)
    # A6b: every fetch_unsent the RSU saw matches a query that read it
    for site in range(1, 5):
        rsu = load_rsu_view(out / "adversary" / f"rsu_{site}")
        b = score.score_a6b(site, run_a6b(rsu), truth)
        assert b["learnt"] == b["expected"]
    # A6a on the simulation: the report interval is read from the trace alone
    rsu = load_rsu_view(out / "adversary" / "rsu_1")
    res = run_a6a(rsu, publicdata.a6_prior(settings, 1))
    assert res.interval_s == pytest.approx(5.0, abs=0.1)
    a6 = score.score_a6a(res, truth, prior.speed_quantiles)
    assert {r["estimator"] for r in a6} == {"main", "naive"}


# --- A6 on noise-free visits ------------------------------------------------------------------


def rsu_event(
    t: float, event: str, session: str, digest: str = "", found: bool | None = None
) -> RsuEvent:
    status = "stored" if event == "submit" else None
    digests = (digest,) if digest else ()
    return RsuEvent(t, event, status, session, digests, None, None, 1, None, found, None)


def test_a6a_is_exact_on_a_noise_free_straight_road_visit() -> None:
    """A vehicle at 90 km/h (25 m/s) crosses the 500 m serving zone in 20 s: four submissions
    5 s apart. Main: 500 m / (15 s + 5 s) = 90 km/h; naive: 600 m / 20 s = 108 km/h."""
    prior = publicdata.a6_prior(SimSettings(rows=3, cols=3), 5)
    assert zone_length(prior) == pytest.approx(500.0, rel=0.01)
    events = [rsu_event(100.0 + 5 * k, "submit", "s1", f"d{k}") for k in range(4)]
    events += [rsu_event(102.0 + 5 * k, "ack_request", "s1", found=True) for k in range(4)]
    view = RsuView(5, {}, tuple(sorted(events, key=lambda e: e.time)))
    res = run_a6a(view, prior)
    [v] = res.visits
    assert res.interval_s == 5.0 and v.dwell_s == 20.0
    assert v.main_kmh == pytest.approx(90.0, rel=0.01)
    assert v.naive_kmh == pytest.approx(108.0)
    assert v.digests == ("d0", "d1", "d2", "d3")


def test_a6a_ack_presence_caps_the_estimate() -> None:
    """Ack requests show the vehicle stayed in coverage much longer than its two submissions:
    it covered at most half the zone plus the coverage radius in that time."""
    prior = publicdata.a6_prior(SimSettings(rows=3, cols=3), 5)
    events = [rsu_event(100.0, "submit", "s1"), rsu_event(105.0, "submit", "s1")]
    events += [rsu_event(100.0 + k, "ack_request", "s1", found=False) for k in range(60)]
    events += [rsu_event(200.0 + 5 * k, "submit", "s2") for k in range(2)]  # sets the interval
    view = RsuView(5, {}, tuple(sorted(events, key=lambda e: e.time)))
    v = next(x for x in run_a6a(view, prior).visits if x.session == "s1")
    assert v.presence_s == 59.0
    assert v.main_kmh == pytest.approx((zone_length(prior) / 2 + 300.0) / 59.0 * 3.6)
    assert v.main_kmh < zone_length(prior) / v.dwell_s * 3.6


def test_report_interval_is_inferred_from_the_trace() -> None:
    events = [rsu_event(10.0 + 4 * k, "submit", "a") for k in range(5)]
    events.append(rsu_event(39.0, "submit", "a"))  # one late report: the median ignores it
    assert report_interval(sessions_of(RsuView(1, {}, tuple(events)))) == 4.0


def test_a6c_links_by_rhythm_and_is_labelled() -> None:
    """Vehicle 1 ends at A at t = 103 (phase 3 of 5); at B, two sessions start in the window:
    one at t = 105 (phase 0) and one at 108 (phase 3, the same rhythm): the second wins."""
    a = RsuView(1, {}, tuple(rsu_event(93.0 + 5 * k, "submit", "a1") for k in range(3)))
    b_events = [rsu_event(105.0 + 5 * k, "submit", "b-other") for k in range(3)]
    b_events += [rsu_event(108.0 + 5 * k, "submit", "b-same") for k in range(3)]
    b = RsuView(2, {}, tuple(sorted(b_events, key=lambda e: e.time)))
    res = run_a6c(a, b)
    assert res.label == COLLUSION_LABEL and "collusion" in res.label
    [link] = res.links
    assert link.starting == "b-same" and link.candidates == 2


SPEEDY = tuple(float(v) for v in range(0, 200))  # half the prior is >= 100 km/h


def test_baseline_probability_uses_the_prior_rate() -> None:
    view, a1 = single_vehicle_world([("r8", "r9")], [("X",)])
    prior = dataclasses.replace(a3_prior(("X",), presence_s=10.0), road_speeding_rate=0.5)
    [d] = run_a3(view, a1, [prior])
    assert d.m == 2 and d.baseline_probability == pytest.approx(1 - 0.5**2)


def test_fitted_baseline_reads_the_m_bin() -> None:
    """SPEC-QUESTION 95: with a fitted table, the baseline is P(speeding | m bin)."""
    from rangesse.attacks.vehicle import M_BINS, m_bin

    table = tuple(0.1 * k for k in range(len(M_BINS)))
    view, a1 = single_vehicle_world([("r8", "r9")], [("X",)])
    for presence, m in ((10.0, 2), (50.0, 10), (300.0, 60)):
        prior = dataclasses.replace(a3_prior(("X",), presence_s=presence), speeding_by_m=table)
        [d] = run_a3(view, a1, [prior])
        assert d.m == m and d.baseline_probability == pytest.approx(table[m_bin(m)])
    assert m_bin(1) == 0 and m_bin(5) == 1 and m_bin(45) == len(M_BINS) - 1


def test_speeding_by_m_is_fitted_on_visits() -> None:
    """Visits are runs of one vehicle's reports at one RSU; m = presence / interval."""
    reports = [("a", float(t), 60, "urban", 1) for t in range(0, 50, 5)]  # m = 10, speeding
    reports += [("b", float(t), 30, "urban", 1) for t in range(0, 10, 5)]  # m = 2, not
    table = publicdata.speeding_by_m(reports, 5.0, 300.0)
    from rangesse.attacks.vehicle import m_bin

    assert table["urban"][m_bin(10)] > table["urban"][m_bin(2)]
    assert set(table) == {"urban", "highway", "rare"}


def test_largest_anchored_set_is_c() -> None:
    """Two threshold-like sets reach the high end (sizes 2 and 4): c = 4; with n = 10 and
    m = 2, P = 1 - C(6, 2) / C(10, 2) = 2/3."""
    view, a1 = single_vehicle_world(
        [("r8", "r9"), ("r6", "r7", "r8", "r9"), ("r2", "r3")], [("X",), ("X",), ("X",)]
    )
    [d] = run_a3(view, a1, [a3_prior(("X",), presence_s=10.0)])
    assert d.c == 4 and d.probability == pytest.approx(1 - math.comb(6, 2) / math.comb(10, 2))


def test_orientation_decides_the_high_end() -> None:
    """X's order is given fastest first; a threshold-shaped touch profile makes the
    workload-fit rule reverse it, so the anchored set is the one holding r9 (the first)."""
    view, a1 = single_vehicle_world([("r8", "r9"), ("r8", "r9")], [("X",), ("X",)])
    o = a1.checkpoints[max(a1.checkpoints)][0]
    rev = o.hybrid[::-1]
    a1.checkpoints[max(a1.checkpoints)][0] = dataclasses.replace(
        o, hybrid=rev, spectral=rev, pq_frontier=rev,
        hybrid_span={r: (k, k) for k, r in enumerate(rev)},
    )  # fmt: skip
    profile = tuple(1.0 if v >= 100 else 0.05 for v in range(256))
    prior = dataclasses.replace(
        a3_prior(("X",), presence_s=50.0), speed_quantiles=SPEEDY, workload_touch_profile=profile
    )
    [d] = run_a3(view, a1, [prior])
    assert d.c == 2 and d.probability == 1.0


def test_confidence_needs_095() -> None:
    from rangesse.attacks.vehicle import A3Decision

    d = A3Decision("a", 0.7, True, 1, 10, 3, 2, 0.1)
    row = score.score_a3([d], [True], ["quiet"])[0]
    assert row["accuracy"] == 1.0 and row["confident_correct_speeding"] == 0.0
