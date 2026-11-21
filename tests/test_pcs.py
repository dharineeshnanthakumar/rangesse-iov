from collections.abc import Callable, Sequence
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from rangesse import crypto
from rangesse.config import Config, FetchPolicy, I1Mode, Route
from rangesse.crypto import IntegrityError, MasterKeys
from rangesse.dictionary import decrypt_list
from rangesse.encoding import Node, Op, PayloadPlain, decode_tuple, encode_payload
from rangesse.pcs.core import PCS, Record, RecordRejected
from rangesse.pcs.state import AlreadyDeleted, PCSState, RecordState, UnknownRecord
from rangesse.storage.api import DictName, Pair, PayloadItem
from rangesse.storage.memory import MemoryStorage
from rangesse.storage.trace import TracedStorage, TraceWriter, read_trace
from rangesse.tdag import covers
from tests.pcs_helpers import check_cs_matches_state

NOW = 1_700_000_000_000
VID = b"VEHICLE1"
KEYS = MasterKeys(b"\x01" * 32, b"\x02" * 32)
MODES: list[I1Mode] = ["local", "remote"]
ROUTES: list[Route] = ["all", "scoped"]
POLICIES: list[FetchPolicy] = ["all_l2", "live_only"]


def config(**kw: object) -> Config:
    # Phase 1 path with no anonymity thresholds (SPEC-QUESTION 48)
    base = {"m": 16, "h": 4, "direct_ingest": True, "n_min": 1, "k_min": 1}
    return Config(**{**base, **kw})  # type: ignore[arg-type]


def make_pcs(store: object | None = None, path: str | Path = ":memory:", **kw: object) -> PCS:
    backend = MemoryStorage() if store is None else store
    return PCS(config(**kw), KEYS, PCSState(path), backend, clock_ms=lambda: NOW)  # type: ignore[arg-type]


def names(records: Sequence[Record]) -> list[bytes]:
    return sorted(r.data for r in records)


def srid(pcs: PCS, handle: bytes) -> bytes:
    """The storage rid of the record the DO knows by handle (7.1 step 2: they differ)."""
    rid = pcs._state.storage_rid(handle)
    assert rid is not None and rid != handle
    return rid


class HookStorage(MemoryStorage):
    """A CS where a test can run code as a call arrives."""

    def __init__(self) -> None:
        super().__init__()
        self.before: dict[str, Callable[[], None]] = {}

    def _fire(self, call: str) -> None:
        hook = self.before.pop(call, None)
        if hook is not None:
            hook()

    def put_payloads(self, items: Sequence[PayloadItem]) -> None:
        self._fire("put_payloads")
        super().put_payloads(items)

    def get_payloads(self, rids: Sequence[bytes]) -> list[tuple[bytes, bytes | None]]:
        self._fire("get_payloads")
        return super().get_payloads(rids)

    def put_dict(self, index_id: bytes, name: DictName, entries: Sequence[Pair]) -> None:
        self._fire("put_dict")
        super().put_dict(index_id, name, entries)

    def search(self, index_id: bytes, name: DictName, token: bytes) -> list[bytes]:
        self._fire("search")
        return super().search(index_id, name, token)


# --- Insert (7.1) -------------------------------------------------------------


def test_insert_is_searchable_at_once_from_the_buffer() -> None:
    store = MemoryStorage()
    pcs = make_pcs(store)
    handle = pcs.insert(VID, NOW, 7, b"hello")
    assert len(handle) == 16
    assert pcs.query(0, 15) == [Record(VID, NOW, 7, b"hello")]
    assert pcs.query(8, 15) == []
    rid = srid(pcs, handle)
    assert store.get_payloads([rid]) == [(rid, None)]  # not on the CS yet


@pytest.mark.parametrize(
    ("ts", "ok"),
    [
        (NOW, True),
        (NOW - 86_400_000, True),
        (NOW - 86_400_001, False),
        (NOW + 300_000, True),
        (NOW + 300_001, False),
    ],
)
def test_ts_window(ts: int, ok: bool) -> None:
    pcs = make_pcs()
    if ok:
        pcs.insert(VID, ts, 1, b"")
    else:
        with pytest.raises(RecordRejected):
            pcs.insert(VID, ts, 1, b"")
        assert pcs.stats()["directory_records"] == 0


def test_speed_is_clamped_and_counted() -> None:
    pcs = make_pcs()
    pcs.insert(VID, NOW, -5, b"low")
    pcs.insert(VID, NOW, 99, b"high")
    pcs.insert(VID, NOW, 15, b"fine")
    assert pcs.stats()["clamped"] == 2
    assert names(pcs.query(0, 0)) == [b"low"]
    assert names(pcs.query(15, 15)) == [b"fine", b"high"]
    assert {r.speed for r in pcs.query(15, 15)} == {15}


def test_malformed_records_are_rejected() -> None:
    pcs = make_pcs()
    with pytest.raises(RecordRejected):
        pcs.insert(b"short", NOW, 1, b"")
    with pytest.raises(RecordRejected):
        pcs.insert(VID, NOW, 1, b"x" * 993)
    pcs.insert(VID, NOW, 1, b"x" * 992)


def test_insert_many_keeps_order_and_is_all_or_nothing() -> None:
    pcs = make_pcs()
    good = [Record(VID, NOW, 1, b"a"), Record(VID, NOW, 2, b"b")]
    rids = pcs.insert_many(good)
    assert len(set(rids)) == 2
    assert pcs._state.directory_get(srid(pcs, rids[1])).a == 2  # type: ignore[union-attr]
    with pytest.raises(RecordRejected):
        pcs.insert_many([Record(VID, NOW, 3, b"c"), Record(VID, 0, 3, b"d")])
    assert pcs.stats()["directory_records"] == 2


def test_acknowledged_records_survive_reopening_the_state(tmp_path: Path) -> None:
    path = tmp_path / "pcs.db"
    pcs = make_pcs(path=path)
    pcs.insert(VID, NOW, 3, b"kept")
    pcs._state.close()
    assert names(make_pcs(path=path).query(0, 15)) == [b"kept"]


def test_state_uses_wal(tmp_path: Path) -> None:
    state = PCSState(tmp_path / "pcs.db")
    assert state._conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


# --- Build batch (7.3) --------------------------------------------------------


def test_empty_buffer_builds_nothing() -> None:
    pcs = make_pcs()
    assert pcs.build_batch() is None
    assert pcs.stats()["indexes"] == 0


def test_build_moves_records_to_the_cs() -> None:
    store = MemoryStorage()
    pcs = make_pcs(store)
    rid = pcs.insert(VID, NOW, 3, b"a")
    pcs.insert(VID, NOW - 5, 9, b"b")
    meta = pcs.build_batch()
    assert meta is not None and meta.n == 2 and meta.m2 == 2
    assert (meta.min_ts, meta.max_ts) == (NOW - 5, NOW)
    assert meta.c is not None
    stats = pcs.stats()
    assert stats["indexes"] == 1 and stats["open_tuples"] == 0 and stats["closing_tuples"] == 0
    entry = pcs._state.directory_get(srid(pcs, rid))
    assert entry is not None and entry.location == meta.index_id.hex()
    assert len(store.get_payloads([srid(pcs, rid)])[0][1]) == 1052  # type: ignore[arg-type]
    assert names(pcs.query(0, 15)) == [b"a", b"b"]


def test_manifest_entry_fields() -> None:
    pcs = make_pcs()
    pcs.insert(VID, NOW, 3, b"a")
    pcs.build_batch()
    entry = pcs._state.manifest()[0]
    assert entry.level == 0 and entry.tier == "cloud"


def test_full_buffer_closes_the_batch_at_b_max() -> None:
    pcs = make_pcs(b_max=2)
    pcs.insert(VID, NOW, 1, b"a")
    assert pcs.stats()["indexes"] == 0
    pcs.insert(VID, NOW, 2, b"b")
    assert pcs.stats()["indexes"] == 1 and pcs.stats()["open_tuples"] == 0
    assert names(pcs.query(0, 15)) == [b"a", b"b"]


def test_no_batch_exceeds_b_max() -> None:
    pcs = make_pcs(b_max=2)
    pcs.insert_many([Record(VID, NOW, i, bytes([i])) for i in range(5)])
    stats = pcs.stats()
    assert stats["indexes"] == 2 and stats["open_tuples"] == 1
    assert all(e.meta.n == 2 for e in pcs._state.manifest())
    assert len(pcs.query(0, 15)) == 5


def test_tombstones_count_towards_b_max() -> None:
    pcs = make_pcs(b_max=2)
    a, _ = pcs.insert_many([Record(VID, NOW, 1, b"a"), Record(VID, NOW, 2, b"b")])
    pcs.insert(VID, NOW, 3, b"c")
    assert pcs.stats()["open_tuples"] == 1
    pcs.delete(a)
    assert pcs.stats()["open_tuples"] == 0 and pcs.stats()["indexes"] == 2
    assert names(pcs.query(0, 15)) == [b"b", b"c"]


def test_payloads_are_uploaded_before_the_index(tmp_path: Path) -> None:
    path = tmp_path / "t.jsonl"
    writer = TraceWriter(path)
    pcs = make_pcs(TracedStorage(MemoryStorage(), writer), i1_mode="remote")
    pcs.insert(VID, NOW, 3, b"a")
    pcs.build_batch()
    writer.close()
    assert [r["call"] for r in read_trace(path)] == ["put_payloads", "put_dict", "put_dict"]


def test_tombstone_only_batch_uploads_no_payloads(tmp_path: Path) -> None:
    path = tmp_path / "t.jsonl"
    writer = TraceWriter(path)
    pcs = make_pcs(TracedStorage(MemoryStorage(), writer))
    rid = pcs.insert(VID, NOW, 3, b"a")
    pcs.build_batch()
    pcs.delete(rid)
    pcs.build_batch()
    writer.close()
    assert [r["call"] for r in read_trace(path)] == [
        "put_payloads",
        "put_dict",
        "put_dict",
    ]


def test_failed_upload_keeps_records_searchable_and_retry_uses_same_ciphertext() -> None:
    store = HookStorage()
    pcs = make_pcs(store)
    rid = pcs.insert(VID, NOW, 3, b"a")

    def fail() -> None:
        raise ConnectionError

    store.before["put_dict"] = fail
    with pytest.raises(ConnectionError):
        pcs.build_batch()
    assert pcs.stats()["closing_tuples"] == 1 and pcs.stats()["indexes"] == 0
    assert names(pcs.query(0, 15)) == [b"a"]
    first = store.get_payloads([srid(pcs, rid)])[0][1]
    assert first is not None

    pcs.insert(VID, NOW, 4, b"later")
    assert pcs.build_batch() is not None  # retries the closing buffer only
    assert store.get_payloads([srid(pcs, rid)])[0][1] == first  # QUESTIONS #5: never sealed twice
    assert pcs.stats()["indexes"] == 1 and pcs.stats()["open_tuples"] == 1
    assert names(pcs.query(0, 15)) == [b"a", b"later"]


# --- Random order (6.3, 7.3 step 3, 7.4 step 6) -------------------------------


def test_payloads_are_uploaded_in_random_order(tmp_path: Path) -> None:
    path = tmp_path / "t.jsonl"
    writer = TraceWriter(path)
    pcs = make_pcs(TracedStorage(MemoryStorage(), writer))
    first_ranks = set()
    for _ in range(30):
        rids = [srid(pcs, pcs.insert(VID, NOW, i % 16, b"")) for i in range(16)]
        pcs.build_batch()
        upload = next(r for r in read_trace(path)[-2:] if r["call"] == "put_payloads")["rids"]
        assert sorted(upload) == sorted(r.hex() for r in rids)  # all of them, in one request
        first_ranks.add(upload.index(rids[0].hex()))
    writer.close()
    assert len(first_ranks) > 5  # the first record inserted lands anywhere in the request


def test_fetch_is_requested_in_random_order(tmp_path: Path) -> None:
    path = tmp_path / "t.jsonl"
    writer = TraceWriter(path)
    pcs = make_pcs(TracedStorage(MemoryStorage(), writer))
    rids = [srid(pcs, pcs.insert(VID, NOW, i, b"")) for i in range(16)]
    pcs.build_batch()
    for _ in range(30):
        pcs.query(0, 15)
    writer.close()
    fetches = [r["rids"] for r in read_trace(path) if r["call"] == "get_payloads"]
    assert len(fetches) == 30  # one request per query
    assert len({f.index(rids[0].hex()) for f in fetches}) > 5


# --- Query (7.4) --------------------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("route", ROUTES)
def test_query_spans_indexes_and_both_buffers(mode: I1Mode, route: Route) -> None:
    store = HookStorage()
    pcs = make_pcs(store, i1_mode=mode, route=route)
    pcs.insert(VID, NOW, 5, b"indexed")
    pcs.build_batch()
    pcs.insert(VID, NOW, 5, b"closing")
    seen: list[list[bytes]] = []

    def query_during_build() -> None:
        pcs.insert(VID, NOW, 5, b"open")
        seen.append(names(pcs.query(5, 5)))

    store.before["put_payloads"] = query_during_build
    pcs.build_batch()
    assert seen == [[b"closing", b"indexed", b"open"]]
    assert names(pcs.query(5, 5)) == [b"closing", b"indexed", b"open"]


def test_scoped_route_touches_only_overlapping_indexes(tmp_path: Path) -> None:
    path = tmp_path / "t.jsonl"
    writer = TraceWriter(path)
    pcs = make_pcs(TracedStorage(MemoryStorage(), writer), route="scoped")
    pcs.insert(VID, NOW - 100, 5, b"old")
    old = pcs.build_batch()
    pcs.insert(VID, NOW, 5, b"new")
    new = pcs.build_batch()
    assert old is not None and new is not None
    assert names(pcs.query(5, 5, NOW - 10, NOW)) == [b"new"]
    assert names(pcs.query(5, 5, None, NOW - 10)) == [b"old"]
    assert names(pcs.query(5, 5, NOW - 100, NOW - 100)) == [b"old"]
    writer.close()
    searched = [r["index_id"] for r in read_trace(path) if r["call"] == "search"]
    assert searched == [new.index_id.hex(), old.index_id.hex(), old.index_id.hex()]


def test_all_route_touches_every_index(tmp_path: Path) -> None:
    path = tmp_path / "t.jsonl"
    writer = TraceWriter(path)
    pcs = make_pcs(TracedStorage(MemoryStorage(), writer), route="all")
    pcs.insert(VID, NOW - 100, 5, b"old")
    old = pcs.build_batch()
    pcs.insert(VID, NOW, 5, b"new")
    new = pcs.build_batch()
    assert old is not None and new is not None
    assert names(pcs.query(5, 5, NOW - 10, NOW)) == [b"new"]
    writer.close()
    searched = {r["index_id"] for r in read_trace(path) if r["call"] == "search"}
    assert searched == {old.index_id.hex(), new.index_id.hex()}


def test_query_rejects_bad_ranges() -> None:
    pcs = make_pcs()
    for lo, hi in [(-1, 3), (5, 4), (0, 16)]:
        with pytest.raises(ValueError):
            pcs.query(lo, hi)


@pytest.mark.parametrize("mode", MODES)
def test_fetch_policies(mode: I1Mode, tmp_path: Path) -> None:
    fetched = {}
    for policy in POLICIES:
        path = tmp_path / f"{policy}.jsonl"
        writer = TraceWriter(path)
        pcs = make_pcs(
            TracedStorage(MemoryStorage(), writer), m=8, h=3, i1_mode=mode, fetch_policy=policy
        )
        for a, name in [(2, b"r0"), (2, b"r1"), (2, b"r2"), (4, b"r3"), (5, b"r4"), (5, b"r5")]:
            pcs.insert(VID, NOW, a, name)
        pcs.build_batch()
        pcs.insert(VID, NOW, 4, b"buffered")
        assert names(pcs.query(3, 5)) == [b"buffered", b"r3", b"r4", b"r5"]
        writer.close()
        fetched[policy] = [r for r in read_trace(path) if r["call"] == "get_payloads"]
        assert len(fetched[policy]) == 1
    assert len(fetched["all_l2"][0]["rids"]) == 4  # one false positive
    assert len(fetched["live_only"][0]["rids"]) == 3  # buffer records need no fetch


def test_no_fetch_when_nothing_is_wanted(tmp_path: Path) -> None:
    path = tmp_path / "t.jsonl"
    writer = TraceWriter(path)
    pcs = make_pcs(TracedStorage(MemoryStorage(), writer))
    pcs.insert(VID, NOW, 5, b"a")
    pcs.build_batch()
    assert pcs.query(6, 7) == []
    writer.close()
    assert "get_payloads" not in {r["call"] for r in read_trace(path)}


# --- Section 9 worked example, delete step ------------------------------------


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("route", ROUTES)
def test_worked_example_delete_step(mode: I1Mode, route: Route) -> None:
    pcs = make_pcs(m=8, h=3, s=2, i1_mode=mode, route=route)
    rids = {
        name: pcs.insert(VID, NOW, a, name)
        for a, name in [(2, b"r0"), (2, b"r1"), (2, b"r2"), (4, b"r3"), (5, b"r4"), (5, b"r5")]
    }
    pcs.build_batch()
    assert names(pcs.query(3, 5)) == [b"r3", b"r4", b"r5"]

    pcs.delete(rids[b"r4"])
    assert names(pcs.query(3, 5)) == [b"r3", b"r5"]  # the tombstone is still in the buffer
    meta = pcs.build_batch()
    assert meta is not None and meta.n == 1 and meta.m2 == 2
    if mode == "local":
        assert meta.c is not None and meta.c[3] == 0 and meta.c[6] == 1
    assert (meta.min_ts, meta.max_ts) == (NOW, NOW)
    assert names(pcs.query(3, 5)) == [b"r3", b"r5"]
    entry = pcs._state.directory_get(srid(pcs, rids[b"r4"]))
    assert entry is not None and entry.state is RecordState.DELETE_PENDING


# --- Test 4, deletion ---------------------------------------------------------
# The cases that need consolidation arrive with it (M5).


@pytest.mark.parametrize("mode", MODES)
def test_delete_while_in_the_buffer_never_reaches_the_cs(mode: I1Mode, tmp_path: Path) -> None:
    path = tmp_path / "t.jsonl"
    writer = TraceWriter(path)
    pcs = make_pcs(TracedStorage(MemoryStorage(), writer), i1_mode=mode)
    handle = pcs.insert(VID, NOW, 5, b"gone")
    rid = srid(pcs, handle)
    pcs.insert(VID, NOW, 5, b"kept")
    pcs.delete(handle)
    assert pcs._state.storage_rid(handle) is None and pcs._state.directory_get(rid) is None
    assert names(pcs.query(5, 5)) == [b"kept"]
    pcs.build_batch()
    assert names(pcs.query(5, 5)) == [b"kept"]
    writer.close()
    assert rid.hex() not in path.read_text() and handle.hex() not in path.read_text()
    with pytest.raises(UnknownRecord):
        pcs.delete(handle)


def test_delete_of_only_buffered_record_builds_nothing() -> None:
    pcs = make_pcs()
    pcs.delete(pcs.insert(VID, NOW, 5, b"gone"))
    assert pcs.build_batch() is None


@pytest.mark.parametrize("mode", MODES)
def test_delete_after_build_stays_deleted_across_builds(mode: I1Mode) -> None:
    pcs = make_pcs(i1_mode=mode)
    rid = pcs.insert(VID, NOW, 5, b"gone")
    pcs.insert(VID, NOW, 6, b"kept")
    pcs.build_batch()
    pcs.delete(rid)
    assert names(pcs.query(0, 15)) == [b"kept"]
    for i in range(3):
        pcs.build_batch()
        pcs.insert(VID, NOW, 6, bytes([i]))
        assert b"gone" not in names(pcs.query(0, 15))


def test_delete_twice_and_unknown_change_nothing() -> None:
    pcs = make_pcs()
    rid = pcs.insert(VID, NOW, 5, b"a")
    pcs.build_batch()
    pcs.delete(rid)
    before = pcs.stats()
    with pytest.raises(AlreadyDeleted):
        pcs.delete(rid)
    with pytest.raises(UnknownRecord):
        pcs.delete(b"\xee" * 16)
    assert pcs.stats() == before


def test_delete_during_build_writes_a_tombstone() -> None:
    """QUESTIONS #8: the record is already on its way to the CS."""
    store = HookStorage()
    pcs = make_pcs(store)
    rid = pcs.insert(VID, NOW, 5, b"gone")
    pcs.insert(VID, NOW, 5, b"kept")
    store.before["put_dict"] = lambda: pcs.delete(rid)
    pcs.build_batch()
    entry = pcs._state.directory_get(srid(pcs, rid))
    assert entry is not None and entry.state is RecordState.DELETE_PENDING
    assert pcs.stats()["open_tuples"] == 1  # the tombstone
    assert names(pcs.query(5, 5)) == [b"kept"]
    pcs.build_batch()
    assert names(pcs.query(5, 5)) == [b"kept"]


def test_immediate_purge_removes_the_payload_only_for_indexed_records() -> None:
    store = MemoryStorage()
    pcs = make_pcs(store, immediate_purge=True)
    handle = pcs.insert(VID, NOW, 5, b"gone")
    rid = srid(pcs, handle)
    pcs.insert(VID, NOW, 5, b"kept")
    pcs.build_batch()
    assert store.get_payloads([rid])[0][1] is not None
    pcs.delete(handle)
    assert store.get_payloads([rid])[0][1] is None
    assert names(pcs.query(5, 5)) == [b"kept"]  # the fetch misses rid: not an error
    pcs.build_batch()
    assert names(pcs.query(5, 5)) == [b"kept"]


def test_without_immediate_purge_the_payload_stays_until_consolidation() -> None:
    store = MemoryStorage()
    pcs = make_pcs(store)
    handle = pcs.insert(VID, NOW, 5, b"gone")
    rid = srid(pcs, handle)
    pcs.build_batch()
    pcs.delete(handle)
    pcs.build_batch()
    assert store.get_payloads([rid])[0][1] is not None


def test_immediate_purge_of_closing_record_waits_for_the_commit() -> None:
    """QUESTIONS #22: purging at delete time would race the payload upload."""
    store = HookStorage()
    pcs = make_pcs(store, immediate_purge=True)
    handle = pcs.insert(VID, NOW, 5, b"gone")
    rid = srid(pcs, handle)
    pcs.insert(VID, NOW, 5, b"kept")
    uploaded: list[bool] = []
    store.before["put_payloads"] = lambda: pcs.delete(handle)
    store.before["put_dict"] = lambda: uploaded.append(store.get_payloads([rid])[0][1] is not None)
    pcs.build_batch()
    assert uploaded == [True]  # it was uploaded with its batch...
    assert store.get_payloads([rid])[0][1] is None  # ...and purged after the commit
    assert names(pcs.query(5, 5)) == [b"kept"]


def test_purge_during_an_in_flight_query_drops_the_record() -> None:
    """QUESTIONS #11: the snapshot predates the delete, so the record looks live."""
    store = HookStorage()
    pcs = make_pcs(store, immediate_purge=True)
    rid = pcs.insert(VID, NOW, 5, b"gone")
    pcs.insert(VID, NOW, 5, b"kept")
    pcs.build_batch()
    store.before["get_payloads"] = lambda: pcs.delete(rid)
    assert names(pcs.query(5, 5)) == [b"kept"]


# --- Test 5, padding ----------------------------------------------------------


def all_i2_lists(store: MemoryStorage, pcs: PCS) -> list[tuple[int, list[bytes]]]:
    """(m2, every non-empty I2 list) per index in the manifest."""
    out = []
    for entry in pcs._state.manifest():
        keys = crypto.index_keys(KEYS.mk_idx, entry.meta.index_id)
        lists = []
        nodes: set[Node] = {n for p in range(entry.meta.m2) for n in covers(p, entry.meta.m2)}
        for node in nodes:
            tk = crypto.token(keys.k_lbl2, node)
            values = store.search(entry.meta.index_id, "I2", tk)
            if values:
                lists.append(values)
        out.append((entry.meta.m2, lists))
    return out


@pytest.mark.parametrize("x", [2, 3, 4])
@pytest.mark.parametrize("mode", MODES)
def test_every_stored_list_is_a_power_of_x(x: int, mode: I1Mode) -> None:
    store = MemoryStorage()
    pcs = make_pcs(store, x=x, i1_mode=mode)
    for n in (1, 3, 5, 7, 11):
        pcs.insert_many([Record(VID, NOW, i % 16, b"") for i in range(n)])
        pcs.build_batch()
    for _, lists in all_i2_lists(store, pcs):
        assert lists
        for values in lists:
            length = len(values)
            while length % x == 0:
                length //= x
            assert length == 1


@pytest.mark.parametrize("mode", MODES)
def test_dummies_are_stored_but_never_returned(mode: I1Mode) -> None:
    store = MemoryStorage()
    pcs = make_pcs(store, i1_mode=mode)
    # All at a = 0: the query's list is node (2, 0), three tuples and one dummy (a = 0, ts = 0)
    pcs.insert_many([Record(VID, NOW, 0, bytes([i])) for i in range(3)])
    meta = pcs.build_batch()
    assert meta is not None
    keys = crypto.index_keys(KEYS.mk_idx, meta.index_id)
    tk = crypto.token(keys.k_lbl2, Node(2, 0))
    values = store.search(meta.index_id, "I2", tk)
    tuples = [decode_tuple(b) for b in decrypt_list(keys.k_enc2, tk, values)]
    assert sum(t.op is Op.DUMMY for t in tuples) == 1
    assert sorted(r.data for r in pcs.query(0, 0)) == [b"\x00", b"\x01", b"\x02"]
    assert pcs.query(0, 0, 0, 0) == []  # the dummy's own a and ts pass both filters


# --- Integrity (7.4 step 7) ---------------------------------------------------


def test_modified_payload_is_an_integrity_error() -> None:
    store = MemoryStorage()
    pcs = make_pcs(store)
    rid = srid(pcs, pcs.insert(VID, NOW, 5, b"a"))
    pcs.build_batch()
    blob = store.get_payloads([rid])[0][1]
    assert blob is not None
    store.put_payloads([(rid, blob[:-1] + bytes([blob[-1] ^ 1]))])
    with pytest.raises(IntegrityError):
        pcs.query(5, 5)


@pytest.mark.parametrize("policy", POLICIES)
def test_missing_payload_of_a_live_record_is_an_integrity_error(policy: FetchPolicy) -> None:
    store = MemoryStorage()
    pcs = make_pcs(store, fetch_policy=policy)
    rid = srid(pcs, pcs.insert(VID, NOW, 5, b"a"))
    pcs.build_batch()
    store.delete_payloads([rid])
    with pytest.raises(IntegrityError):
        pcs.query(5, 5)


@pytest.mark.parametrize(
    ("a", "ts"),
    [(6, NOW), (5, NOW - 1)],
)
def test_payload_header_mismatch_is_an_integrity_error(a: int, ts: int) -> None:
    store = MemoryStorage()
    pcs = make_pcs(store)
    rid = srid(pcs, pcs.insert(VID, NOW, 5, b"a"))
    pcs.build_batch()
    forged = encode_payload(PayloadPlain(VID, ts, a, b"a"), 1024)
    store.put_payloads([(rid, crypto.seal_payload(KEYS.mk_pay, rid, forged))])
    with pytest.raises(IntegrityError):
        pcs.query(5, 5)


# --- Test 3, plaintext oracle -------------------------------------------------

_insert = st.tuples(st.just("ins"), st.integers(-2, 18), st.integers(0, 50))
_delete = st.tuples(st.just("del"), st.integers(0, 1000))
_query = st.tuples(
    st.just("query"),
    st.integers(0, 15),
    st.integers(0, 15),
    st.none() | st.integers(0, 50),
    st.none() | st.integers(0, 50),
)
# Weighted so that most examples build several indexes and merge them
operations = st.lists(
    st.one_of(
        _insert,
        _insert,
        _insert,
        _delete,
        st.tuples(st.just("build")),
        st.tuples(st.just("build")),
        st.tuples(st.just("merge")),
        _query,
    ),
    min_size=20,
    max_size=80,
)


@settings(max_examples=200, deadline=None)
@given(
    operations,
    st.sampled_from(MODES),
    st.sampled_from(ROUTES),
    st.sampled_from(POLICIES),
    st.booleans(),
    st.sampled_from([2, 3]),
    st.sampled_from([3, 2**20]),
    st.sampled_from([2, 3]),
    st.booleans(),
)
def test_query_always_equals_the_oracle(
    ops: list[tuple[object, ...]],
    mode: I1Mode,
    route: Route,
    policy: FetchPolicy,
    purge: bool,
    x: int,
    b_max: int,
    s: int,
    rekey: bool,
) -> None:
    store = MemoryStorage()
    pcs = make_pcs(
        store,
        i1_mode=mode,
        route=route,
        fetch_policy=policy,
        immediate_purge=purge,
        x=x,
        b_max=b_max,
        s=s,
        rekey_payloads=rekey,
    )
    oracle: dict[int, tuple[int, int]] = {}  # record number -> (clamped a, ts)
    rids: list[bytes] = []

    def check(lo: int, hi: int, t1: int | None, t2: int | None) -> None:
        low = None if t1 is None else NOW - 50 + t1
        high = None if t2 is None else NOW - 50 + t2
        got = pcs.query(lo, hi, low, high)
        want = [
            number
            for number, (a, ts) in oracle.items()
            if lo <= a <= hi and (low is None or low <= ts) and (high is None or ts <= high)
        ]
        assert sorted(int.from_bytes(r.data, "big") for r in got) == sorted(want)
        for record in got:
            number = int.from_bytes(record.data, "big")
            assert (record.speed, record.ts) == oracle[number]
            assert record.vid == VID

    for op in ops:
        kind = op[0]
        if kind == "ins":
            speed, offset = op[1], op[2]
            assert isinstance(speed, int) and isinstance(offset, int)
            ts = NOW - 50 + offset
            number = len(rids)
            rids.append(pcs.insert(VID, ts, speed, number.to_bytes(4, "big")))
            oracle[number] = (max(0, min(15, speed)), ts)
        elif kind == "del" and rids:
            assert isinstance(op[1], int)
            number = op[1] % len(rids)
            if number in oracle:
                pcs.delete(rids[number])
                del oracle[number]
            else:
                with pytest.raises((UnknownRecord, AlreadyDeleted)):
                    pcs.delete(rids[number])
        elif kind == "build":
            pcs.build_batch()
        elif kind == "merge":
            pcs.consolidate()
        elif kind == "query":
            a, b, t1, t2 = op[1:]
            assert isinstance(a, int) and isinstance(b, int)
            check(min(a, b), max(a, b), t1, t2)  # type: ignore[arg-type]
    check(0, 15, None, None)
    check_cs_matches_state(pcs, store)
