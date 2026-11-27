"""A1 (docs/ATTACKS.md §3, AT-M1): rid ownership, spectral seriation, the A1 run and its
scoring."""

from __future__ import annotations

import math
import random
from pathlib import Path

import pytest

from rangesse.attacks import order, score
from rangesse.attacks.order import run_a1, spectral_order
from rangesse.attacks.ownership import attribute, i2_entry_count, n_from_entries, split_fetch
from rangesse.attacks.prior import A1Prior
from rangesse.attacks.views import CloudView, Event, Query, load_cloud_view
from rangesse.config import Config
from rangesse.eval import storage_model, trace_export, workloads
from rangesse.sim.simulation import SimSettings

# --- Spectral seriation ---------------------------------------------------------------------


def interval_sets(hidden: list[str], rng: random.Random, count: int) -> list[set[str]]:
    n = len(hidden)
    sets = [set(hidden[i : i + 2]) for i in range(n - 1)]  # connected, every pair separated
    for _ in range(count):
        a = rng.randrange(n - 1)
        sets.append(set(hidden[a : a + 2 + rng.randrange(min(8, n - a - 1))]))
    return sets


@pytest.mark.parametrize("dense_limit", [order.DENSE_LIMIT, 10])
def test_seriation_recovers_noise_free_intervals_exactly(
    dense_limit: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On interval sets alone (a Robinson co-occurrence matrix), the Fiedler order is the hidden
    order up to reflection; with a small limit the sparse eigensolver path is the one used."""
    monkeypatch.setattr(order, "DENSE_LIMIT", dense_limit)
    rng = random.Random(3)
    hidden = [f"r{i:03d}" for i in range(120)]
    rng.shuffle(hidden)
    got = spectral_order(sorted(hidden), interval_sets(hidden, rng, 300))
    assert got in (hidden, hidden[::-1])


def test_seriation_orders_components_and_unseen_records() -> None:
    hidden_a = ["a1", "a2", "a3", "a4"]
    hidden_b = ["b1", "b2", "b3"]
    sets = [{"a1", "a2"}, {"a2", "a3"}, {"a3", "a4"}, {"b1", "b2"}, {"b2", "b3"}]
    got = spectral_order(sorted([*hidden_a, *hidden_b, "y", "z"]), sets)
    # SPEC-QUESTION 85: the records no set holds go together in the middle of the order
    assert got[3:5] == ["y", "z"]
    rest = [r for r in got if r not in ("y", "z")]
    assert rest[:4] in (hidden_a, hidden_a[::-1]) and rest[4:] in (hidden_b, hidden_b[::-1])


# --- Ownership ------------------------------------------------------------------------------


@pytest.mark.parametrize("x", [2, 3])
def test_entry_count_matches_the_storage_model(x: int) -> None:
    for n in [*range(1, 130), 1000, 4097]:
        assert i2_entry_count(n, x) == storage_model.i2_entries(n, x), (n, x)
        assert n_from_entries(i2_entry_count(n, x), x) == n


def ev(t: float, call: str, index_id: str | None = None, rids: tuple[str, ...] = (),
       count: int | None = None, name: str | None = "I2") -> Event:  # fmt: skip
    return Event(t, call, index_id, name, rids, (), count, None)


def test_build_pass_pairs_payloads_and_skips_tombstone_builds() -> None:
    """A build pass: payloads of regions 1, 2 and 4, then dictionaries of regions 1 to 4, where
    region 3 built tombstones only (no payload upload; its n from the entry count is smaller
    than region 4's payload count). Then a merge of A and B, with one rid purged later."""
    a, b, d = ("a1", "a2", "a3"), ("b1", "b2"), ("d1", "d2", "d3", "d4", "d5")
    events = (
        ev(1, "put_payloads", rids=a),
        ev(1, "put_payloads", rids=b),
        ev(1, "put_payloads", rids=d),
        ev(2, "put_dict", "A", count=i2_entry_count(3, 2)),
        ev(2, "put_dict", "B", count=i2_entry_count(2, 2)),
        ev(2, "put_dict", "C", count=i2_entry_count(1, 2)),  # one tombstone
        ev(2, "put_dict", "D", count=i2_entry_count(5, 2)),
        ev(3, "dump_dict", "A"),
        ev(3, "dump_dict", "B"),
        ev(4, "put_dict", "AB", count=i2_entry_count(5, 2)),
        ev(5, "delete_index", "A"),
        ev(5, "delete_index", "B"),
        ev(5, "delete_payloads", rids=("a2",)),
    )
    own = attribute(CloudView({"x": 2}, (), events))
    assert own.owner == {
        "A": {"a1", "a3"},  # a2 was purged
        "B": set(b),
        "C": set(),  # tombstones only: no payload upload of its own
        "D": set(d),
        "AB": {"a1", "a3", *b},
    }
    assert own.parents == {"AB": ("A", "B")}
    assert set(own.alive(4.5)) == {"A", "B", "C", "D", "AB"}
    assert set(own.alive(6)) == {"C", "D", "AB"}
    q = Query(0, 4.5, ("AB", "D"), (), ("a1", "b2", "d3", "zz"), ())
    assert split_fetch(q.fetched_rids, q.index_ids, own) == {
        "AB": frozenset({"a1", "b2"}),
        "D": frozenset({"d3"}),
    }


@pytest.fixture(scope="module")
def merged_export(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A run with many merges, some within one simulation step, and uniform ranges."""
    out = tmp_path_factory.mktemp("a1")
    cfg = Config(n_min=4, k_min=2, b_max=16, s=2, delta_s=20.0, fetch_policy="live_only")
    w = workloads.uniform(150, seed=7)
    trace_export.run_phase2(
        out, cfg, SimSettings(rows=2, cols=2, vehicles=8, seed=4), 400.0, 0, 4, w
    )
    return out


def test_ownership_is_perfect_on_the_simulation(merged_export: Path) -> None:
    view = load_cloud_view(merged_export / "adversary" / "cloud")
    truth = score.load_ground_truth(merged_export / "ground_truth")
    s = score.score_ownership(attribute(view), truth)
    assert s["indexes"] > 50 and s["exact_share"] == 1.0 and s["rids_wrong"] == 0, s


# --- A1 run and scoring ---------------------------------------------------------------------


def test_a1_run_and_score(merged_export: Path) -> None:
    view = load_cloud_view(merged_export / "adversary" / "cloud")
    truth = score.load_ground_truth(merged_export / "ground_truth")
    result = run_a1(view, A1Prior(), checkpoints=(10, 30, 100))
    assert set(result.checkpoints) == {q for q in (10, 30, 100) if q <= len(view.queries)}
    rows = score.score_a1(result, truth)
    assert rows and all(r["baseline_tau"] == 0.0 for r in rows)
    last = rows[-1]
    assert last["indexes_touched"] > 0
    assert 0.3 < last["tau_pq"] <= 1.0  # over touched records: uniform ranges reveal much
    assert last["records_touched"] <= last["records"] and not math.isnan(last["tau_pq_all"])
    assert last["advantage_pq"] == last["tau_pq"]


def test_tau_b_uses_ties_and_reflection() -> None:
    speed = {"a": 10, "b": 20, "c": 20, "d": 30}
    # 5 concordant pairs, 1 tied in speed: tau-b = 5 / sqrt(6 * 5)
    assert score.tau_b(["a", "b", "c", "d"], speed) == pytest.approx(5 / math.sqrt(30))
    assert score.tau_b(["d", "c", "b", "a"], speed) == pytest.approx(5 / math.sqrt(30))
    assert score.tau_b(["a", "d", "b", "c"], speed) < 1.0
    assert math.isnan(score.tau_b(["b", "c"], speed))  # all tied


def test_pq_metrics() -> None:
    speed = {"a": 1, "b": 2, "c": 3, "d": 4}
    # A Q-node over two leaves and a P-node: pairs across its 3 children are fixed
    resolution, oracle = score.pq_metrics(("Q", ["a", "b", ("P", ["c", "d"])]), speed)
    # 5 fixed pairs, all concordant; the free pair (c, d) is a tie of the recovered order
    assert resolution == pytest.approx(5 / 6) and oracle == pytest.approx(5 / math.sqrt(30))
    assert score.pq_metrics(("P", ["a", "b", "c", "d"]), speed) == (0.0, 0.0)
    # Orientation per Q-node: a reversed inner Q still scores as fully concordant
    _, inner = score.pq_metrics(("Q", ["a", ("Q", ["d", "c", "b"])]), speed)
    assert inner == pytest.approx(1.0)


def test_time_cap_stops_reductions_and_is_reported() -> None:
    """With a cap of 0 s every index stops after its first reduction; the result lists the
    capped indexes, and later sets still count (sets, touches) but are not applied."""
    rids = ("r0", "r1", "r2", "r3", "r4", "r5")
    events = (
        ev(1, "put_payloads", rids=rids),
        ev(2, "put_dict", "X", count=i2_entry_count(6, 2)),
    )
    fetches = (("r0", "r1", "r2"), ("r1", "r2", "r3"), ("r3", "r4"))
    queries = tuple(Query(i, 10.0 + i, ("X",), (), f, ()) for i, f in enumerate(fetches))
    view = CloudView({"x": 2}, queries, events)
    free = run_a1(view, A1Prior(), (3,))
    capped = run_a1(view, A1Prior(), (3,), time_cap_s=0.0)
    assert free.capped == {} and free.time_cap_s is None
    assert set(capped.capped) == {"X"} and capped.capped["X"]["at_query"] == 1.0
    assert capped.time_cap_s == 0.0
    (o,) = capped.checkpoints[3]
    (f,) = free.checkpoints[3]
    assert o.pq_capped and not f.pq_capped
    assert o.pq_applied == 1 and f.pq_applied == 3
    assert o.sets == f.sets == 3 and o.touches == f.touches
