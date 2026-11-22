"""Per-region batching (P2 §7.3, SPEC-QUESTION 47, 56, 58) and consolidation (§7.4):
§13.2 test 7 (the n_min / k_min invariant, as a property test), test 8 (merges never mix
regions), the flooding property tests of #47, and parallel builds (#55).
"""

from __future__ import annotations

import itertools
import os
import time
from collections.abc import Sequence
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from rangesse import index
from rangesse.encoding import PayloadPlain, encode_payload
from rangesse.envelope import AckStatus
from rangesse.index import BuildJob, BuiltIndex
from rangesse.pcs import batching, core
from rangesse.pcs.state import NewRecord
from rangesse.storage.memory import MemoryStorage
from tests.p2_helpers import vid_of
from tests.p2_pcs import Net, RecordingStore, p2_config
from tests.pcs_helpers import NOW, check_cs_matches_state, index_tuples

MODES = [(m, r) for m in ("local", "remote") for r in ("all", "scoped")]
_seq = itertools.count(1)


@pytest.fixture(params=MODES, ids=[f"{m}-{r}" for m, r in MODES])
def modes(request: pytest.FixtureRequest) -> dict[str, Any]:
    mode, route = request.param
    return {"i1_mode": mode, "route": route}


def stage(net: Net, region: int, vid: bytes, n: int = 1) -> None:
    """Put n records of one vid straight into a region's staging buffer."""
    recs = []
    for _ in range(n):
        seq = next(_seq)
        payload = encode_payload(PayloadPlain(vid, NOW, 3, b"", seq), net.cfg.p)
        rng = net.pcs.rng
        recs.append(NewRecord(rng.rid(), rng.rid(), 3, NOW, payload, vid, seq, region, region))
    net.state.add_records(recs, 0)
    net.pcs.staged(region)


# --- The rule itself ----------------------------------------------------------------------


def V(*ids: int) -> list[bytes]:
    return [vid_of(i) for i in ids]


def test_chunk_is_the_phase1_chunk_when_it_qualifies() -> None:
    cfg = p2_config(n_min=2, k_min=2, b_max=4)
    assert batching.chunk_length(V(1, 2, 1, 2, 1, 2), cfg) == 4  # min(B_max, all)
    assert batching.chunk_length(V(1, 2, 1), cfg) == 3
    assert batching.chunk_length(V(1), cfg) is None


def test_chunk_extends_past_b_max_to_the_shortest_qualifying_prefix() -> None:
    cfg = p2_config(n_min=3, k_min=3, b_max=4)
    vids = V(1, 1, 1, 1, 1, 2, 2, 3, 3, 4)
    assert batching.chunk_length(vids, cfg) == 8  # soft cap: 1..3 all present at 8
    assert batching.shortest_qualifying(vids, 3, 3) == 8
    assert batching.chunk_length(V(1, 1, 1, 1, 1, 2, 2), cfg) is None


def test_decide() -> None:
    cfg = p2_config(n_min=2, k_min=2, b_max=4)
    q = V(1, 2, 1)
    assert batching.decide(q, cfg, False, False) == (None, False)  # waits for Delta
    assert batching.decide(q, cfg, True, False) == (3, False)
    assert batching.decide(q, cfg, False, True) == (3, False)  # forced: no timing
    full = V(1, 2, 1, 2)
    assert batching.decide(full, cfg, False, False) == (4, False)  # B_max trigger
    flood = V(1, 1, 1, 1, 1)
    assert batching.decide(flood, cfg, True, True) == (None, True)  # overflow
    assert batching.decide(V(1), cfg, True, True) == (None, False)


# --- Timing, triggers and STAGING_OVERFLOW --------------------------------------------------


def test_region_builds_after_delta(modes: dict[str, Any]) -> None:
    net = Net(n_min=2, k_min=2, b_max=100, delta_s=60, **modes)
    stage(net, 1, vid_of(1))
    stage(net, 1, vid_of(2))
    net.clock.now += 59.9
    assert net.pcs.build_all() == []
    net.clock.now += 0.1
    (meta,) = net.pcs.build_all()
    assert meta.n == 2 and net.state.manifest()[0].region_id == 1
    # The next chunk waits Delta from the last build
    stage(net, 1, vid_of(3))
    stage(net, 1, vid_of(4))
    net.clock.now += 30
    assert net.pcs.build_all() == []
    net.clock.now += 30
    assert len(net.pcs.build_all()) == 1
    net.state.close()


def test_b_max_trigger_and_force(modes: dict[str, Any]) -> None:
    net = Net(n_min=2, k_min=2, b_max=3, **modes)
    stage(net, 1, vid_of(1))
    stage(net, 1, vid_of(2))
    assert net.pcs.build_all() == []  # neither Delta nor B_max yet
    stage(net, 1, vid_of(1))
    (meta,) = net.pcs.build_all()  # B_max reached: no need to wait
    assert meta.n == 3
    stage(net, 2, vid_of(1))
    assert net.pcs.build_all(force=True) == []  # forced, but the chunk does not qualify
    assert net.pcs.build_batch() is None
    stage(net, 2, vid_of(2))
    assert net.pcs.build_batch() is not None  # forced, and it qualifies
    net.state.close()


def test_staging_overflow_alarm_once_until_it_clears(modes: dict[str, Any]) -> None:
    net = Net(n_min=2, k_min=2, b_max=3, **modes)
    stage(net, 1, vid_of(1), 3)
    net.pcs.build_all()
    net.pcs.build_all(force=True)
    stage(net, 1, vid_of(1), 2)
    net.pcs.build_all()
    assert net.alarms() == ["STAGING_OVERFLOW"]
    assert net.state.manifest() == ()
    stage(net, 1, vid_of(2))  # another vehicle arrives: the whole flood qualifies
    (meta,) = net.pcs.build_all()
    assert meta.n == 6  # the soft cap: longer than B_max, built whole
    net.pcs.build_all()  # cleared
    stage(net, 1, vid_of(1), 3)
    net.pcs.build_all()
    assert net.alarms() == ["STAGING_OVERFLOW", "STAGING_OVERFLOW"]  # raised again
    net.check_invariant()
    net.state.close()


def test_delta_timer_restarts_after_a_restart(tmp_path: Path) -> None:
    net = Net(tmp_path / "pcs.sqlite", n_min=2, k_min=2, b_max=100, delta_s=60)
    stage(net, 1, vid_of(1))
    stage(net, 1, vid_of(2))
    net.clock.now += 50
    net.restart()
    net.clock.now += 50  # 100 s after staging, but only 50 s after the restart
    assert net.pcs.build_all() == []
    net.clock.now += 10
    assert len(net.pcs.build_all()) == 1
    net.state.close()


# --- Test 7: the invariant, as a property test ------------------------------------------------

op = st.one_of(
    st.tuples(
        st.just("record"),
        st.sampled_from([0] * 8 + list(range(1, 6))),  # vehicle 0 sends most of the traffic
        st.integers(1, 3),
        st.integers(1, 4),  # a burst
    ),
    st.tuples(st.just("delete"), st.integers(0, 5), st.integers(1, 3), st.integers(1, 2)),
    st.tuples(st.just("tick"), st.sampled_from([1, 10, 61]), st.just(0), st.just(0)),
    st.tuples(st.just("force"), st.just(0), st.just(0), st.just(0)),
    st.tuples(st.just("merge"), st.just(0), st.just(0), st.just(0)),
)


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(ops=st.lists(op, min_size=30, max_size=90), mode=st.sampled_from(MODES))
def test_batching_invariant_property(
    ops: Sequence[tuple[str, int, int, int]], mode: tuple[str, str]
) -> None:
    """After every step, every index on the cloud has >= n_min tuples from >= k_min vids,
    including when one vehicle sends most of the traffic, with deletes and merges."""
    i1_mode, route = mode
    net = Net(n_min=4, k_min=3, b_max=6, s=2, i1_mode=i1_mode, route=route)
    vehicles = [net.vehicle(i) for i in range(6)]
    handles: dict[int, list[bytes]] = {i: [] for i in range(6)}
    for kind, a, b, n in ops:
        for _ in range(n):
            if kind == "record":
                ack = net.record(vehicles[a], b, speed=a)
                assert ack.status is AckStatus.ACCEPTED
                handles[a].append(ack.handle)
            elif kind == "delete" and handles[a]:
                net.delete(vehicles[a], handles[a].pop(0), b)
        if kind == "tick":
            net.clock.now += a
            net.pcs.build_all()
            net.pcs.consolidate()
        elif kind == "force":
            net.pcs.build_all(force=True)
        elif kind == "merge":
            net.pcs.consolidate()
        net.check_invariant()
    live = [h for hs in handles.values() for h in hs]
    assert all(net.state.by_handle(h) is not None for h in live)
    assert len(net.pcs.query(0, 15)) == len(live)
    net.state.close()


# --- The flooding properties of SPEC-QUESTION 47 --------------------------------------------


@settings(max_examples=25, deadline=None)
@given(
    flood=st.integers(1, 30),
    n_min=st.integers(1, 6),
    k_min=st.integers(2, 4),
    b_max=st.integers(6, 10),
)
def test_one_vehicle_flooding_never_builds(flood: int, n_min: int, k_min: int, b_max: int) -> None:
    k_min = min(k_min, n_min) if n_min >= 2 else 2
    n_min = max(n_min, k_min)
    net = Net(n_min=n_min, k_min=k_min, b_max=b_max)
    stage(net, 1, vid_of(0), flood)
    for _ in range(3):
        net.clock.now += 1000
        assert net.pcs.build_all() == []
        assert net.pcs.build_all(force=True) == []
        assert net.pcs.consolidate() == []
    assert net.state.manifest() == ()
    expected = ["STAGING_OVERFLOW"] if flood >= b_max else []
    assert net.alarms() == expected
    # As soon as enough other vehicles arrive, the region builds, flood included
    for i in range(1, k_min):
        assert net.pcs.build_all() == []
        stage(net, 1, vid_of(i))
    built = net.pcs.build_all()
    total = flood + k_min - 1
    if total < n_min:  # not enough tuples yet: one more record from anyone
        assert built == []
        stage(net, 1, vid_of(1), n_min - total)
        built = net.pcs.build_all()
    (meta,) = built
    assert meta.n >= max(n_min, min(b_max, flood + k_min - 1))
    net.check_invariant()
    net.state.close()


# --- Test 8: merges never mix regions ----------------------------------------------------------


@settings(max_examples=25, deadline=None)
@given(
    traffic=st.lists(st.tuples(st.integers(1, 4), st.integers(0, 4)), min_size=8, max_size=60),
    mode=st.sampled_from(MODES),
)
def test_merges_never_mix_regions(
    traffic: Sequence[tuple[int, int]], mode: tuple[str, str]
) -> None:
    i1_mode, route = mode
    net = Net(
        n_rsus=4,
        regions={1: 10, 2: 10, 3: 20, 4: 30},
        n_min=2,
        k_min=2,
        b_max=3,
        s=2,
        i1_mode=i1_mode,
        route=route,
    )
    vehicles = [net.vehicle(i) for i in range(5)]
    for i, (rsu, v) in enumerate(traffic):
        net.record(vehicles[v], rsu, speed=v)
        if i % 4 == 3:
            net.pcs.build_all(force=True)
            net.pcs.consolidate()
    net.pcs.build_all(force=True)
    net.pcs.consolidate()
    for e in net.state.manifest():
        rids = {t.rid for t in index_tuples(net.pcs, net.store, e.meta.index_id)}
        regions = {d.region_id for d in net.state.directory_entries(rids).values()}
        assert regions == {e.region_id}
    assert {e.region_id for e in net.state.manifest()} <= {10, 20, 30}
    net.check_invariant()
    net.state.close()


def test_a_merge_across_regions_is_refused() -> None:
    net = Net(n_min=1, k_min=1, b_max=100)
    stage(net, 1, vid_of(1))
    stage(net, 2, vid_of(1))
    net.pcs.build_all(force=True)
    ids = [e.meta.index_id for e in net.state.manifest()]
    assert len(ids) == 2
    net.state.start_merge(0, ids)
    with pytest.raises(RuntimeError, match="one region"):
        net.pcs.consolidate()
    net.state.close()


# --- SPEC-QUESTION 59: cancellation is optional (P2 §7.4) --------------------------------------


def merge_calls(store: RecordingStore, net: Net) -> list[str]:
    store.recording, store.calls = True, []
    net.pcs.consolidate()
    net.pcs.collect_garbage()
    store.recording = False
    return store.calls


def _pairs_scenario(modes: dict[str, Any]) -> tuple[Net, RecordingStore, list[bytes], list[Any]]:
    """Region 1 gets index A (4 INS from a and b), then index B (3 tombstones of A's
    records and 1 INS from c). Merging A and B with cancellation would leave 2 tuples."""
    store = RecordingStore()
    net = Net(store=store, n_min=4, k_min=2, b_max=4, s=2, **modes)
    a, b, c = net.vehicle(1), net.vehicle(2), net.vehicle(3)
    hs = [net.record(x, 1, data=bytes([i])).handle for i, x in enumerate((a, b, a, b))]
    assert net.pcs.build_batch() is not None
    for x, h in ((a, hs[0]), (b, hs[1]), (a, hs[2])):
        assert net.delete(x, h, 1).status is AckStatus.DELETED
    net.record(c, 1, data=b"c")
    assert net.pcs.build_batch() is not None
    return net, store, hs, [a, b, c]


def test_merge_keeps_pairs_when_cancelling_would_break_the_thresholds(
    modes: dict[str, Any],
) -> None:
    net, store, hs, _ = _pairs_scenario(modes)
    deleted_rids = {net.state.by_handle(h).rid for h in hs[:3]}  # type: ignore[union-attr]
    (result,) = net.pcs.consolidate()
    net.pcs.collect_garbage()
    assert result.new is not None and result.cancelled == 0
    assert result.new.n == 8  # 4 INS + 3 DEL + 1 INS: nothing removed
    net.check_invariant()
    # Delete-wins still hides the deleted records
    assert sorted(r.data for r in net.pcs.query(0, 15)) == [b"\x03", b"c"]
    # Nothing purged: their payloads stay on the cloud, their records stay DELETE_PENDING
    assert deleted_rids <= set(store._payloads)
    for h in hs[:3]:
        entry = net.state.by_handle(h)
        assert entry is not None and entry.location == result.new.index_id.hex()
    assert net.alarms() == []
    net.state.close()


def test_a_later_merge_that_can_cancel_does(modes: dict[str, Any]) -> None:
    net, store, hs, vs = _pairs_scenario(modes)
    deleted_rids = {net.state.by_handle(h).rid for h in hs[:3]}  # type: ignore[union-attr]
    net.pcs.consolidate()  # level 1: keeps the pairs
    for _ in range(2):  # two more qualifying level-0 indexes, merged to level 1
        for x in (vs[0], vs[1], vs[2], vs[0]):
            net.record(x, 1, data=b"more")
        assert net.pcs.build_batch() is not None
    results = net.pcs.consolidate()  # level 0 -> 1, then level 1 -> 2
    net.pcs.collect_garbage()
    assert [r.level for r in results] == [0, 1]
    assert results[0].cancelled == 0 and results[1].cancelled == 3
    assert not deleted_rids & set(store._payloads)  # purged
    for h in hs[:3]:
        assert net.state.by_handle(h) is None  # left the directory with the cancel
    assert sorted(r.data for r in net.pcs.query(0, 15)).count(b"more") == 8
    net.check_invariant()
    check_cs_matches_state(net.pcs, store)
    net.state.close()


def test_a_merge_that_keeps_pairs_looks_like_any_other_merge(modes: dict[str, Any]) -> None:
    net, store, _, _ = _pairs_scenario(modes)
    keeping = merge_calls(store, net)
    net.state.close()
    # A merge of two indexes with no deletes at all
    plain_store = RecordingStore()
    plain = Net(store=plain_store, n_min=4, k_min=2, b_max=4, s=2, **modes)
    vs = [plain.vehicle(i) for i in range(3)]
    for _ in range(2):
        for x in (vs[0], vs[1], vs[0], vs[2]):
            plain.record(x, 1)
        assert plain.pcs.build_batch() is not None
    ordinary = merge_calls(plain_store, plain)
    plain.state.close()
    # Download, then upload, then the old indexes go; no purge in either
    assert keeping == ordinary
    assert keeping[:2] == ["dump_dict:I2", "dump_dict:I2"]
    assert "delete_payloads" not in keeping
    assert keeping.count("delete_index") == 2


def test_delta_survives_a_restart(tmp_path: Path) -> None:
    """SPEC-QUESTION 61: the last-build time is persisted."""
    net = Net(tmp_path / "pcs.sqlite", n_min=2, k_min=2, b_max=100, delta_s=60)
    stage(net, 1, vid_of(1))
    stage(net, 1, vid_of(2))
    net.clock.now += 60
    assert len(net.pcs.build_all()) == 1
    net.clock.now += 50
    net.now_ms += 50_000
    net.restart()
    stage(net, 1, vid_of(1))
    stage(net, 1, vid_of(2))
    net.clock.now += 9
    net.now_ms += 9_000
    assert net.pcs.build_all() == []  # 59 s since the build
    net.clock.now += 1
    net.now_ms += 1_000
    assert len(net.pcs.build_all()) == 1  # 60 s since the build, 10 s since the restart
    net.state.close()


# --- SPEC-QUESTION 55: regions build in parallel, up to build_workers --------------------------


def _slow_job(log: Path, job: BuildJob) -> BuiltIndex | None:
    """A build job that takes at least 0.4 s and logs which process ran it, and when."""
    start = time.time()
    time.sleep(0.4)
    built = index.run_build_job(job)
    (log / job.index_id.hex()).write_text(f"{os.getpid()} {start} {time.time()}")
    return built


def _peak_overlap(intervals: list[tuple[float, float]]) -> int:
    events = sorted([(s, 1) for s, _ in intervals] + [(e, -1) for _, e in intervals])
    peak = active = 0
    for _, step in events:
        active += step
        peak = max(peak, active)
    return peak


@pytest.mark.parametrize("workers", [1, 2, 4])
def test_parallel_builds(workers: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Dictionary builds run in up to build_workers worker processes; the main process does
    the uploads and commits."""
    monkeypatch.setattr(core, "run_build_job", partial(_slow_job, tmp_path))
    store = RecordingStore()
    net = Net(n_rsus=4, store=store, n_min=2, k_min=2, b_max=10, build_workers=workers)
    for region in (1, 2, 3, 4):
        stage(net, region, vid_of(1))
        stage(net, region, vid_of(2))
    store.recording = True
    built = net.pcs.build_all(force=True)
    assert len(built) == 4
    assert sorted(e.region_id for e in net.state.manifest()) == [1, 2, 3, 4]
    logs = [p.read_text().split() for p in tmp_path.iterdir()]
    assert len(logs) == 4
    pids = {int(pid) for pid, _, _ in logs}
    if workers == 1:
        assert pids == {os.getpid()}  # inline, no pool
    else:
        assert os.getpid() not in pids and 1 < len(pids) <= workers
        # forkserver, not fork: the PCS server forks from a process running threads
        context = net.pcs._build_executor()._mp_context
        assert context is not None and context.get_start_method() == "forkserver"
    assert _peak_overlap([(float(s), float(e)) for _, s, e in logs]) == min(workers, 4)
    # Uploads stay in the main process: all payloads first, then each region's dictionary
    assert store.calls == ["put_payloads"] * 4 + ["put_dict:I2"] * 4
    net.pcs.close()
    net.state.close()


def _run_seeded(workers: int, i1_mode: str, seed: int = 1234) -> dict[str, Any]:
    """Three rounds of staging, building and merging over four regions, under a seeded RNG;
    everything the PCS stored and uploaded."""
    store = MemoryStorage()
    net = Net(
        n_rsus=4, store=store, n_min=2, k_min=2, b_max=6, s=2, build_workers=workers,
        i1_mode=i1_mode, test_mode=True, rng_seed=seed,
    )  # fmt: skip
    for round_ in range(3):
        for region in (1, 2, 3, 4):
            for v in range(1 + region % 3):
                stage(net, region, vid_of(v + 1), n=1 + round_)
        net.pcs.build_all(force=True)
        net.pcs.consolidate()
    with net.state.reader() as db:
        tables = {
            name: db.execute(f"SELECT * FROM {name} ORDER BY 1, 2").fetchall()
            for name in ("manifest", "directory", "buffer")
        }
    result = {"payloads": dict(store._payloads), "dicts": dict(store._dicts), **tables}
    net.pcs.close()
    net.state.close()
    return result


@pytest.mark.parametrize("i1_mode", ["local", "remote"])
def test_one_and_four_workers_give_identical_bytes(i1_mode: str) -> None:
    """Same seed, 1 or 4 build workers: the same index ids, dictionaries, payloads and PCS
    state, byte for byte."""
    global _seq
    _seq = itertools.count(1)
    one = _run_seeded(1, i1_mode)
    _seq = itertools.count(1)
    four = _run_seeded(4, i1_mode)
    assert one["manifest"] and one["dicts"] and one["payloads"]
    assert len({k[0] for k in one["dicts"]}) >= 4  # indexes in several regions
    for key in one:
        assert one[key] == four[key], key
    # A different seed gives different bytes, so the comparison above is not vacuous
    _seq = itertools.count(1)
    other = _run_seeded(1, i1_mode, 99)
    assert other["dicts"] != one["dicts"]


def test_delta_counts_from_the_last_build_not_the_next_tuple() -> None:
    net = Net(n_min=2, k_min=2, b_max=100, delta_s=60)
    stage(net, 1, vid_of(1))
    stage(net, 1, vid_of(2))
    net.clock.now += 60
    assert len(net.pcs.build_all()) == 1  # built at t + 60
    net.clock.now += 50
    stage(net, 1, vid_of(1))  # staged 50 s after the build
    stage(net, 1, vid_of(2))
    net.clock.now += 10  # 60 s after the build, 10 s after staging
    assert len(net.pcs.build_all()) == 1
    net.state.close()
