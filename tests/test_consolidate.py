"""Consolidation (SPEC 7.5): merges, tombstones, rekeying, purges and deferred deletion."""

import threading
from pathlib import Path

import pytest

from rangesse import crypto
from rangesse.config import I1Mode
from rangesse.encoding import Node, Op
from rangesse.pcs.core import Record, SnapshotExpired
from rangesse.pcs.state import AlreadyDeleted, RecordState, UnknownRecord
from rangesse.storage.memory import MemoryStorage
from rangesse.storage.trace import TracedStorage, TraceWriter, read_trace
from rangesse.tdag import covers
from tests.pcs_helpers import (
    KEYS,
    NOW,
    VID,
    Clock,
    HookStorage,
    check_cs_matches_state,
    cs_indexes,
    cs_payloads,
    directory,
    index_tuples,
    make_pcs,
    manifest_ids,
    names,
    srid,
)

MODES: list[I1Mode] = ["local", "remote"]
WORKED = [(2, b"r0"), (2, b"r1"), (2, b"r2"), (4, b"r3"), (5, b"r4"), (5, b"r5")]


# --- Section 9 worked example, consolidation step -----------------------------


@pytest.mark.parametrize("mode", MODES)
def test_worked_example_consolidation(mode: I1Mode, tmp_path: Path) -> None:
    path = tmp_path / "t.jsonl"
    writer = TraceWriter(path)
    store = MemoryStorage()
    pcs = make_pcs(TracedStorage(store, writer), m=8, h=3, s=2, i1_mode=mode)  # type: ignore[arg-type]
    rids = {name: pcs.insert(VID, NOW, a, name) for a, name in WORKED}
    srids = {name: srid(pcs, handle) for name, handle in rids.items()}
    pcs.build_batch()
    pcs.delete(rids[b"r4"])
    pcs.build_batch()
    old = manifest_ids(pcs)

    results = pcs.consolidate()
    assert len(results) == 1
    merged = results[0].new
    assert merged is not None and results[0].cancelled == 1
    assert merged.n == 5 and merged.m2 == 8
    if mode == "local":
        assert merged.c == (0, 0, 0, 3, 3, 4, 5, 5, 5)
    (entry,) = pcs._state.manifest()
    assert entry.level == 1 and entry.meta == merged

    # r4's INS and DEL cancelled: its payload and directory entry are gone
    assert srids[b"r4"] not in directory(pcs) and pcs._state.storage_rid(rids[b"r4"]) is None
    assert srids[b"r4"] not in cs_payloads(store)
    assert cs_indexes(store) == {merged.index_id} and not old & cs_indexes(store)
    values = sorted(t.a for t in set(index_tuples(pcs, store, merged.index_id)) if t.op is Op.INS)
    assert values == [2, 2, 2, 4, 5]

    before = len(read_trace(path))
    assert names(pcs.query(3, 5)) == [b"r3", b"r5"]
    writer.close()
    calls = read_trace(path)[before:]
    search = [r for r in calls if r["call"] == "search" and r["name"] == "I2"][-1]
    keys = crypto.index_keys(KEYS.mk_idx, merged.index_id)
    assert search["token"] == crypto.token(keys.k_lbl2, Node(1, 3)).hex()
    fetch = next(r for r in calls if r["call"] == "get_payloads")
    assert sorted(fetch["rids"]) == sorted(
        [srids[b"r3"].hex(), srids[b"r5"].hex()]
    )  # no false positive
    check_cs_matches_state(pcs, store)


def test_consolidation_trace_shows_the_spec_order(tmp_path: Path) -> None:
    path = tmp_path / "t.jsonl"
    writer = TraceWriter(path)
    pcs = make_pcs(TracedStorage(MemoryStorage(), writer))  # type: ignore[arg-type]
    rid = pcs.insert(VID, NOW, 3, b"a")
    pcs.insert(VID, NOW, 4, b"b")
    pcs.build_batch()
    pcs.delete(rid)
    pcs.build_batch()
    before = len(read_trace(path))
    pcs.consolidate()
    writer.close()
    calls = [r["call"] for r in read_trace(path)[before:]]
    assert calls == [
        "dump_dict",
        "dump_dict",
        "put_dict",
        "delete_index",
        "delete_index",
        "delete_payloads",
    ]


# --- Levels and cascading -----------------------------------------------------


def levels(pcs: object) -> list[int]:
    return sorted(e.level for e in pcs._state.manifest())  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("s", "batches", "expected"),
    [(2, 4, [2]), (2, 3, [0, 1]), (2, 7, [0, 1, 2]), (3, 9, [2]), (3, 8, [0, 0, 1, 1])],
)
def test_cascading_merges(s: int, batches: int, expected: list[int]) -> None:
    store = MemoryStorage()
    pcs = make_pcs(store, s=s)
    for i in range(batches):
        pcs.insert(VID, NOW, i % 16, bytes([i]))
        pcs.build_batch()
    pcs.consolidate()
    assert levels(pcs) == expected
    assert names(pcs.query(0, 15)) == [bytes([i]) for i in range(batches)]
    check_cs_matches_state(pcs, store)


def test_nothing_to_merge_below_s() -> None:
    pcs = make_pcs(s=3)
    for i in range(2):
        pcs.insert(VID, NOW, i, b"")
        pcs.build_batch()
    assert pcs.consolidate() == []
    assert levels(pcs) == [0, 0]


def test_merges_oldest_s_at_a_level() -> None:
    pcs = make_pcs(s=2)
    built = []
    for i in range(3):
        pcs.insert(VID, NOW, i, b"")
        built.append(pcs.build_batch())
    (result,) = pcs.consolidate()
    assert list(result.old_ids) == [built[0].index_id, built[1].index_id]  # type: ignore[union-attr]


def test_nothing_survives_builds_nothing() -> None:
    store = MemoryStorage()
    pcs = make_pcs(store)
    rids = [pcs.insert(VID, NOW, i, b"") for i in range(3)]
    pcs.build_batch()
    for rid in rids:
        pcs.delete(rid)
    pcs.build_batch()
    (result,) = pcs.consolidate()
    assert result.new is None and result.cancelled == 3
    assert pcs._state.manifest() == ()
    assert cs_indexes(store) == set() and cs_payloads(store) == set() and directory(pcs) == {}


# --- Test 4, deletion with consolidation --------------------------------------


@pytest.mark.parametrize("mode", MODES)
def test_delete_then_consolidate(mode: I1Mode) -> None:
    store = MemoryStorage()
    pcs = make_pcs(store, i1_mode=mode)
    gone = pcs.insert(VID, NOW, 5, b"gone")
    gone_rid = srid(pcs, gone)
    pcs.insert(VID, NOW, 5, b"kept")
    pcs.build_batch()
    pcs.delete(gone)
    pcs.build_batch()
    pcs.consolidate()
    assert names(pcs.query(0, 15)) == [b"kept"]
    assert gone_rid not in cs_payloads(store) and gone_rid not in directory(pcs)
    assert pcs._state.storage_rid(gone) is None
    for i in range(6):  # more batches and merges: it never comes back
        pcs.insert(VID, NOW, 5, bytes([i]))
        pcs.build_batch()
        pcs.consolidate()
        assert b"gone" not in names(pcs.query(0, 15))
    check_cs_matches_state(pcs, store)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("rekey", [False, True])
def test_ins_and_del_at_different_levels(mode: I1Mode, rekey: bool) -> None:
    store = MemoryStorage()
    pcs = make_pcs(store, i1_mode=mode, rekey_payloads=rekey)
    gone = pcs.insert(VID, NOW, 5, b"gone")
    pcs.build_batch()
    pcs.insert(VID, NOW, 6, b"a")
    pcs.build_batch()
    pcs.consolidate()  # the INS is now at level 1
    assert levels(pcs) == [1]

    pcs.delete(gone)
    pcs.build_batch()  # the DEL is at level 0
    assert levels(pcs) == [0, 1]
    assert names(pcs.query(0, 15)) == [b"a"]

    pcs.insert(VID, NOW, 7, b"b")
    pcs.build_batch()
    pcs.consolidate()  # level 0 merges: the DEL is kept, its INS is elsewhere and still pending
    # ...and the new level-1 index cascades with the INS's: now they cancel
    assert levels(pcs) == [2]
    assert names(pcs.query(0, 15)) == [b"a", b"b"]
    handles = {h for (h,) in pcs._state._conn.execute("SELECT handle FROM directory")}
    assert gone not in handles
    assert pcs._state._conn.execute("SELECT COUNT(*) FROM directory WHERE a = 5").fetchone()[0] == 0
    check_cs_matches_state(pcs, store)


def test_del_kept_while_its_ins_is_outside_the_merge() -> None:
    store = MemoryStorage()
    pcs = make_pcs(store, s=2)
    gone = pcs.insert(VID, NOW, 5, b"gone")
    gone_rid = srid(pcs, gone)
    pcs.build_batch()  # X: the INS
    pcs.delete(gone)
    pcs.insert(VID, NOW, 1, b"a")
    pcs.build_batch()  # Y: the DEL
    pcs.insert(VID, NOW, 2, b"b")
    pcs.build_batch()  # Z
    # Merge Y and Z only, by making X look newer: move it to the end of the manifest
    db = pcs._state._conn
    db.execute("UPDATE manifest SET seq = 1000 WHERE seq = (SELECT MIN(seq) FROM manifest)")
    (result, *_) = pcs.consolidate()
    assert result.new is not None and result.cancelled == 0
    kept = index_tuples(pcs, store, result.new.index_id)
    assert any(t.op is Op.DEL and t.rid == gone_rid for t in kept)
    assert names(pcs.query(0, 15)) == [b"a", b"b"]


def test_del_dropped_when_directory_no_longer_pending() -> None:
    """7.5 step 4, 'otherwise drop it'. Unreachable in normal use: forced here."""
    store = MemoryStorage()
    pcs = make_pcs(store, s=2)
    gone = pcs.insert(VID, NOW, 5, b"gone")
    pcs.build_batch()
    pcs.delete(gone)
    pcs.insert(VID, NOW, 1, b"a")
    pcs.build_batch()
    pcs.insert(VID, NOW, 2, b"b")
    pcs.build_batch()
    db = pcs._state._conn
    db.execute("UPDATE manifest SET seq = 1000 WHERE seq = (SELECT MIN(seq) FROM manifest)")
    db.execute("UPDATE directory SET state = 'LIVE' WHERE handle = ?", (gone,))
    (result, *_) = pcs.consolidate()
    assert result.new is not None
    assert not any(t.op is Op.DEL for t in index_tuples(pcs, store, result.new.index_id))


# --- rekey_payloads -----------------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
def test_rekey_gives_live_records_fresh_rids(mode: I1Mode) -> None:
    store = MemoryStorage()
    pcs = make_pcs(store, i1_mode=mode, rekey_payloads=True)
    live = [srid(pcs, pcs.insert(VID, NOW, i, bytes([i]))) for i in range(4)]
    pending_handle = pcs.insert(VID, NOW, 9, b"pending")
    pending = srid(pcs, pending_handle)
    pcs.build_batch()
    pcs.insert(VID, NOW, 10, b"other")
    pcs.build_batch()
    pcs.delete(pending_handle)  # its DEL stays in the buffer, outside the merge

    (result,) = pcs.consolidate()
    assert result.rekeyed == 5  # four live ones and "other"
    entries = directory(pcs)
    assert not set(live) & set(entries)  # the old rids are gone from the directory
    assert not set(live) & cs_payloads(store)  # and their payloads from the CS
    assert pending in entries and entries[pending][0] == RecordState.DELETE_PENDING.value
    assert pending in cs_payloads(store)  # keeps its rid, so its tombstone still matches
    assert names(pcs.query(0, 15)) == [bytes([i]) for i in range(4)] + [b"other"]
    pcs.build_batch()
    pcs.insert(VID, NOW, 11, b"x")
    pcs.build_batch()
    pcs.consolidate()
    assert b"pending" not in names(pcs.query(0, 15))
    check_cs_matches_state(pcs, store)


@pytest.mark.parametrize("merges", [1, 2])
def test_rekeyed_record_is_deleted_by_the_rid_the_do_was_given(merges: int) -> None:
    """QUESTIONS #25: rekeying changes the rid, but the DO only knows the original one."""
    store = MemoryStorage()
    pcs = make_pcs(store, rekey_payloads=True)
    given = pcs.insert(VID, NOW, 5, b"gone")
    pcs.build_batch()
    for i in range(2**merges - 1):  # merges rounds of rekeying, cascading
        pcs.insert(VID, NOW, 6, bytes([i]))
        pcs.build_batch()
    before = srid(pcs, given)
    pcs.consolidate()
    after = srid(pcs, given)  # still found under the handle the DO holds...
    assert after != before and before not in directory(pcs)  # ...with a new storage rid
    pcs.delete(given)
    assert b"gone" not in names(pcs.query(0, 15))
    with pytest.raises(AlreadyDeleted):
        pcs.delete(given)
    pcs.build_batch()
    pcs.insert(VID, NOW, 7, b"x")
    pcs.build_batch()
    pcs.consolidate()
    assert b"gone" not in names(pcs.query(0, 15))
    # One merge: the tombstone has met and cancelled the INS, so the record is gone.
    # Two: the INS sits a level higher, so the record is still DELETE_PENDING.
    with pytest.raises(UnknownRecord if merges == 1 else AlreadyDeleted):
        pcs.delete(given)
    handles = {h for (h,) in pcs._state._conn.execute("SELECT handle FROM directory")}
    assert (given in handles) == (merges == 2)  # once cancelled, gone under its handle too
    check_cs_matches_state(pcs, store)


def test_without_rekey_rids_are_stable() -> None:
    pcs = make_pcs()
    rids = [srid(pcs, pcs.insert(VID, NOW, i, b"")) for i in range(4)]
    pcs.build_batch()
    pcs.insert(VID, NOW, 9, b"")
    pcs.build_batch()
    pcs.consolidate()
    assert set(rids) <= set(directory(pcs))


def test_old_payloads_are_deleted_only_after_the_commit() -> None:
    """QUESTIONS #6: a query on the pre-merge snapshot still finds every old payload."""
    store = HookStorage()
    clock = Clock()
    pcs = make_pcs(store, clock=clock, rekey_payloads=True)
    for i in range(4):
        pcs.insert(VID, NOW, i, bytes([i]))
    pcs.build_batch()
    pcs.insert(VID, NOW, 9, b"x")
    pcs.build_batch()
    old_rids = set(directory(pcs))

    seen: list[set[bytes]] = []
    store.before["put_dict"] = lambda: seen.append(cs_payloads(store) & old_rids)
    pcs.consolidate()
    assert seen == [old_rids]  # new index being uploaded: old payloads all still there
    assert not cs_payloads(store) & old_rids


# --- QUESTIONS #10 after a merge ----------------------------------------------


@pytest.mark.parametrize("rekey", [False, True])
def test_merged_dummies_use_ins_rids_of_the_new_index(rekey: bool) -> None:
    store = MemoryStorage()
    pcs = make_pcs(store, rekey_payloads=rekey)
    rids = [pcs.insert(VID, NOW, i % 16, b"") for i in range(5)]
    purged = {srid(pcs, handle) for handle in rids[:3]}
    pcs.build_batch()
    for handle in rids[:3]:
        pcs.delete(handle)
    pcs.insert(VID, NOW, 9, b"")
    pcs.build_batch()
    (result,) = pcs.consolidate()
    assert result.new is not None
    tuples = index_tuples(pcs, store, result.new.index_id)
    dummies = {t.rid for t in tuples if t.op is Op.DUMMY}
    ins = {t.rid for t in tuples if t.op is Op.INS}
    assert dummies and dummies <= ins
    assert not dummies & purged  # never a purged record


def test_merged_tombstone_only_index_uses_del_rids() -> None:
    store = MemoryStorage()
    pcs = make_pcs(store, s=2)
    rids = [pcs.insert(VID, NOW, i, bytes([i])) for i in range(4)]
    deleted = {srid(pcs, handle) for handle in rids[:3]}
    pcs.build_batch()  # X: four INS
    pcs.delete(rids[0])
    pcs.delete(rids[1])
    pcs.build_batch()  # Y: two DEL
    pcs.delete(rids[2])
    pcs.build_batch()  # Z: one DEL
    # Keep X out of the merge by moving it to the end of the manifest: Y and Z merge
    db = pcs._state._conn
    db.execute("UPDATE manifest SET seq = 1000 WHERE seq = (SELECT MIN(seq) FROM manifest)")
    (result,) = pcs.consolidate()
    assert result.new is not None and result.new.n == 3
    tuples = index_tuples(pcs, store, result.new.index_id)
    assert {t.op for t in tuples} == {Op.DEL, Op.DUMMY}  # no INS to draw from
    assert {t.rid for t in tuples if t.op is Op.DUMMY} <= deleted
    assert names(pcs.query(0, 15)) == [b"\x03"]


# --- Purges in random order (7.5 step 8) --------------------------------------


def test_purges_are_sent_in_random_order(tmp_path: Path) -> None:
    path = tmp_path / "t.jsonl"
    writer = TraceWriter(path)
    pcs = make_pcs(TracedStorage(MemoryStorage(), writer))  # type: ignore[arg-type]
    first_ranks = set()
    for _ in range(30):
        handles = [pcs.insert(VID, NOW, i, b"") for i in range(16)]
        rids = [srid(pcs, handle) for handle in handles]
        pcs.build_batch()
        for handle in handles:
            pcs.delete(handle)
        pcs.build_batch()
        pcs.consolidate()
        purge = [r for r in read_trace(path) if r["call"] == "delete_payloads"][-1]["rids"]
        assert sorted(purge) == sorted(r.hex() for r in rids)  # all of them, in one request
        first_ranks.add(purge.index(rids[0].hex()))
    writer.close()
    assert len(first_ranks) > 5


def test_rekey_fetch_and_upload_are_in_random_order(tmp_path: Path) -> None:
    fetch_ranks, upload_ranks = set(), set()
    for round_ in range(30):
        path = tmp_path / f"{round_}.jsonl"
        writer = TraceWriter(path)
        pcs = make_pcs(TracedStorage(MemoryStorage(), writer), rekey_payloads=True)  # type: ignore[arg-type]
        rids = [srid(pcs, pcs.insert(VID, NOW, i, b"")) for i in range(8)]
        pcs.build_batch()
        pcs.insert(VID, NOW, 9, b"")
        pcs.build_batch()
        before = len(read_trace(path))
        pcs.consolidate()
        writer.close()
        calls = read_trace(path)[before:]
        fetch = next(r for r in calls if r["call"] == "get_payloads")["rids"]
        assert sorted(fetch) == sorted(r.hex() for r in directory_before_rekey(rids, calls))
        fetch_ranks.add(fetch.index(rids[0].hex()))
        upload = next(r for r in calls if r["call"] == "put_payloads")["rids"]
        new_first = pcs._state.directory_get(rids[0])
        assert new_first is None  # renamed
        upload_ranks.add(tuple(sorted(upload)).index(upload[0]))
    assert len(fetch_ranks) > 5
    assert len(upload_ranks) > 5


def directory_before_rekey(rids: list[bytes], calls: list[dict[str, object]]) -> list[bytes]:
    """The nine live rids fetched for rekeying: the eight inserted first plus the ninth."""
    fetch = next(r for r in calls if r["call"] == "get_payloads")["rids"]
    assert isinstance(fetch, list)
    extra = [bytes.fromhex(h) for h in fetch if bytes.fromhex(h) not in rids]
    assert len(extra) == 1
    return [*rids, *extra]


# --- Unlinkability --------------------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("rekey", [False, True])
def test_merged_index_shares_nothing_with_old_ones(mode: I1Mode, rekey: bool) -> None:
    store = HookStorage()
    pcs = make_pcs(store, i1_mode=mode, rekey_payloads=rekey)
    for batch in range(2):
        for i in range(6):
            pcs.insert(VID, NOW, i, bytes([batch, i]))
        pcs.build_batch()
    old = {e.meta.index_id: e.meta for e in pcs._state.manifest()}
    old_pairs = {
        (index_id, name): store.dump_dict(index_id, name)  # type: ignore[arg-type]
        for index_id in old
        for name in ("I1", "I2")
    }
    old_rids = set(directory(pcs))
    (result,) = pcs.consolidate()
    new = result.new
    assert new is not None and new.index_id not in old

    def tokens(index_id: bytes, m2: int) -> set[bytes]:
        keys = crypto.index_keys(KEYS.mk_idx, index_id)
        nodes = {n for p in range(m2) for n in covers(p, m2)} | {
            n for v in range(16) for n in covers(v, 16)
        }
        return {crypto.token(k, n) for k in (keys.k_lbl1, keys.k_lbl2) for n in nodes}

    new_tokens = tokens(new.index_id, new.m2)
    for index_id, meta in old.items():
        assert not new_tokens & tokens(index_id, meta.m2)
    new_labels, new_values = set(), set()
    for name in ("I1", "I2"):
        for lbl, value in store.dump_dict(new.index_id, name):  # type: ignore[arg-type]
            new_labels.add(lbl)
            new_values.add(value)
    for pairs in old_pairs.values():
        assert not {lbl for lbl, _ in pairs} & new_labels
        assert not {v for _, v in pairs} & new_values

    new_rids = set(directory(pcs))
    if rekey:
        assert not new_rids & old_rids  # no surviving rid is reused
        assert len(new_rids) == len(old_rids)
    else:
        assert new_rids == old_rids


# --- QUESTIONS #7: deletion waits for snapshots, up to a timeout ----------------


def test_old_indexes_stay_until_running_queries_finish() -> None:
    store = HookStorage()
    pcs = make_pcs(store)
    for i in range(2):
        pcs.insert(VID, NOW, 5, bytes([i]))
        pcs.build_batch()
    old = manifest_ids(pcs)
    in_search, merged = threading.Event(), threading.Event()
    store.before["search"] = lambda: (in_search.set(), merged.wait(5))  # type: ignore[func-returns-value]
    answers: list[list[bytes]] = []
    query = threading.Thread(target=lambda: answers.append(names(pcs.query(5, 5))))
    query.start()
    assert in_search.wait(5)

    pcs.consolidate()
    assert old <= cs_indexes(store)  # the running query still needs them
    assert pcs.stats()["gc_pending"] == 2
    merged.set()
    query.join(5)
    assert answers == [[b"\x00", b"\x01"]]

    pcs.collect_garbage()
    assert not old & cs_indexes(store)
    check_cs_matches_state(pcs, store)  # type: ignore[arg-type]


def test_a_query_past_the_timeout_fails_cleanly() -> None:
    store = HookStorage()
    clock = Clock()
    pcs = make_pcs(store, clock=clock, snapshot_timeout_s=60)
    for i in range(2):
        pcs.insert(VID, NOW, 5, bytes([i]))
        pcs.build_batch()
    old = manifest_ids(pcs)

    def stall_then_merge() -> None:
        clock.now += 61  # this query is stuck past the timeout...
        pcs.consolidate()  # ...so the merge's cleanup does not wait for it

    store.before["search"] = stall_then_merge
    with pytest.raises(SnapshotExpired):
        pcs.query(5, 5)
    assert not old & cs_indexes(store)
    assert names(pcs.query(5, 5)) == [b"\x00", b"\x01"]  # a new query is fine


def test_a_query_within_the_timeout_holds_cleanup_back() -> None:
    store = HookStorage()
    clock = Clock()
    pcs = make_pcs(store, clock=clock, snapshot_timeout_s=60)
    for i in range(2):
        pcs.insert(VID, NOW, 5, bytes([i]))
        pcs.build_batch()
    old = manifest_ids(pcs)

    def slow_then_merge() -> None:
        clock.now += 59
        pcs.consolidate()

    store.before["search"] = slow_then_merge
    assert names(pcs.query(5, 5)) == [b"\x00", b"\x01"]
    assert old <= cs_indexes(store)
    clock.now += 2
    pcs.collect_garbage()
    assert not old & cs_indexes(store)


# --- Retry in the same process (QUESTIONS #5) -----------------------------------


def test_failed_merge_retries_with_the_same_rekey_ciphertext() -> None:
    store = HookStorage()
    pcs = make_pcs(store, rekey_payloads=True)
    for i in range(3):
        pcs.insert(VID, NOW, i, bytes([i]))
    pcs.build_batch()
    pcs.insert(VID, NOW, 9, b"x")
    pcs.build_batch()

    def fail() -> None:
        raise ConnectionError

    uploaded: list[dict[bytes, bytes]] = []
    real_put = MemoryStorage.put_payloads

    def recording_put(self: MemoryStorage, items: list[tuple[bytes, bytes]]) -> None:
        uploaded.append(dict(items))
        real_put(self, items)

    store.put_payloads = recording_put.__get__(store)  # type: ignore[method-assign]
    store.before["put_dict"] = fail
    with pytest.raises(ConnectionError):
        pcs.consolidate()
    first_try = uploaded[-1]
    assert pcs._state.merge_job() is not None and pcs._state.pending_indexes() != []

    (result,) = pcs.consolidate()
    assert uploaded[-1] == first_try  # the same new rids and the same bytes
    assert set(directory(pcs)) >= set(first_try)
    assert result.new is not None
    check_cs_matches_state(pcs, store)
    assert names(pcs.query(0, 15)) == [b"\x00", b"\x01", b"\x02", b"x"]


def test_rekey_mapping_for_a_record_deleted_between_attempts_is_purged() -> None:
    store = HookStorage()
    pcs = make_pcs(store, rekey_payloads=True)
    rids = [pcs.insert(VID, NOW, i, bytes([i])) for i in range(3)]
    first_rid = srid(pcs, rids[0])
    pcs.build_batch()
    pcs.insert(VID, NOW, 9, b"x")
    pcs.build_batch()

    def fail() -> None:
        raise ConnectionError

    store.before["put_dict"] = fail
    with pytest.raises(ConnectionError):
        pcs.consolidate()
    unused_new_rid = pcs._state.rekey_map()[first_rid][0]
    assert unused_new_rid in cs_payloads(store)
    pcs.delete(rids[0])  # now DELETE_PENDING: it keeps its old rid
    pcs.consolidate()
    assert unused_new_rid not in cs_payloads(store)
    assert names(pcs.query(0, 15)) == [b"\x01", b"\x02", b"x"]
    check_cs_matches_state(pcs, store)


def test_immediate_purge_and_consolidation() -> None:
    store = MemoryStorage()
    pcs = make_pcs(store, immediate_purge=True, rekey_payloads=True)
    handle = pcs.insert(VID, NOW, 5, b"gone")
    rid = srid(pcs, handle)
    pcs.insert(VID, NOW, 6, b"a")
    pcs.build_batch()
    assert rid in cs_payloads(store)
    pcs.delete(handle)
    assert rid not in cs_payloads(store)
    pcs.insert(VID, NOW, 7, b"b")
    pcs.build_batch()
    pcs.consolidate()
    assert names(pcs.query(0, 15)) == [b"a", b"b"]
    check_cs_matches_state(pcs, store)


def test_merge_does_not_block_inserts_or_queries() -> None:
    store = HookStorage()
    pcs = make_pcs(store)
    for i in range(2):
        pcs.insert(VID, NOW, 5, bytes([i]))
        pcs.build_batch()
    during: list[list[bytes]] = []

    def work_during_merge() -> None:
        pcs.insert(VID, NOW, 5, b"new")
        during.append(names(pcs.query(5, 5)))

    store.before["put_dict"] = work_during_merge
    pcs.consolidate()
    assert during == [[b"\x00", b"\x01", b"new"]]
    assert names(pcs.query(5, 5)) == [b"\x00", b"\x01", b"new"]


def test_records_built_during_a_merge_are_kept() -> None:
    store = HookStorage()
    pcs = make_pcs(store, s=2)
    for i in range(2):
        pcs.insert(VID, NOW, 5, bytes([i]))
        pcs.build_batch()
    pcs.insert(VID, NOW, 5, b"later")
    builder = threading.Thread(target=pcs.build_batch)
    store.before["put_dict"] = builder.start  # a build starts while the merge uploads
    pcs.consolidate()
    builder.join(5)
    assert names(pcs.query(5, 5)) == [b"\x00", b"\x01", b"later"]
    assert sorted(levels(pcs)) == [0, 1]


def test_insert_many_during_cascade_keeps_every_record() -> None:
    pcs = make_pcs(s=2, b_max=2)
    pcs.insert_many([Record(VID, NOW, i, bytes([i])) for i in range(9)])
    pcs.consolidate()
    assert names(pcs.query(0, 15)) == [bytes([i]) for i in range(9)]


def test_purge_order_does_not_follow_queue_order() -> None:
    """The purge set is queued in a known order here, so an unshuffled purge would show."""
    store = HookStorage()
    pcs = make_pcs(store)
    rids = [bytes([i]) * 16 for i in range(16)]
    sent: list[list[bytes]] = []
    real_delete = MemoryStorage.delete_payloads

    def recording_delete(self: MemoryStorage, items: list[bytes]) -> None:
        sent.append(list(items))
        real_delete(self, items)

    store.delete_payloads = recording_delete.__get__(store)  # type: ignore[method-assign]
    for _ in range(30):
        pcs._state._conn.executemany(
            "INSERT INTO gc_queue (kind, item, retire_epoch) VALUES ('payload', ?, 0)",
            [(rid,) for rid in rids],
        )
        pcs.collect_garbage()
    assert all(sorted(s) == rids for s in sent)
    assert len({s.index(rids[0]) for s in sent}) > 5
