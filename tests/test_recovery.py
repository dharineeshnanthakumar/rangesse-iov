"""Section 12 test 8: kill the PCS during a build or a merge, restart, recover.

A crash is an exception raised from rangesse.pcs.core.crash_point. The PCS object is then
dropped and a new one opens the same SQLite file; the CS (in memory) lives on, as a real
cloud would.
"""

from pathlib import Path

import pytest

from rangesse.config import I1Mode
from rangesse.pcs import core
from rangesse.pcs.state import AlreadyDeleted, UnknownRecord
from tests.pcs_helpers import (
    NOW,
    VID,
    HookStorage,
    check_cs_matches_state,
    cs_payloads,
    directory,
    make_pcs,
    names,
)


class Crash(Exception):
    pass


def arm(monkeypatch: pytest.MonkeyPatch, point: str) -> list[str]:
    """Crash the first time the PCS reaches point. Returns the points reached, in order."""
    reached: list[str] = []

    def hook(name: str) -> None:
        reached.append(name)
        if name == point and reached.count(point) == 1:
            raise Crash(point)

    monkeypatch.setattr(core, "crash_point", hook)
    return reached


class Workload:
    """Drives a PCS and remembers what the DO was told."""

    def __init__(self, path: Path, store: HookStorage, **cfg: object) -> None:
        self.path, self.store, self.cfg = path, store, cfg
        self.pcs = make_pcs(store, path, **cfg)
        self.live: dict[bytes, bytes] = {}  # data -> handle, acknowledged and not deleted
        self.deleted: dict[bytes, bytes] = {}  # data -> handle, delete acknowledged
        self.deleted_rids: set[bytes] = set()  # their storage rids (final: never rekeyed)
        self.count = 0

    def insert(self, n: int) -> None:
        for _ in range(n):
            data = self.count.to_bytes(2, "big")
            self.live[data] = self.pcs.insert(VID, NOW, self.count % 16, data)
            self.count += 1

    def delete(self, data: bytes) -> None:
        rid = self.pcs._state.storage_rid(self.live[data])
        assert rid is not None
        self.deleted_rids.add(rid)
        self.pcs.delete(self.live[data])
        self.deleted[data] = self.live.pop(data)

    def restart(self) -> dict[str, int]:
        self.pcs._state.close()
        self.pcs = make_pcs(self.store, self.path, **self.cfg)
        return self.pcs.recover()

    def check(self) -> None:
        assert names(self.pcs.query(0, 15)) == sorted(self.live)  # nothing lost or back
        check_cs_matches_state(self.pcs, self.store)
        for handle in self.deleted.values():
            with pytest.raises((UnknownRecord, AlreadyDeleted)):
                self.pcs.delete(handle)


BUILD_POINTS = [
    "build:after_payloads",
    "build:after_index",
    "build:after_commit",
    "gc:before_purge",
]
MERGE_POINTS = [
    "merge:after_payloads",
    "merge:after_index",
    "merge:after_commit",
    "gc:index_deleted",
    "gc:before_purge",
]


@pytest.mark.parametrize("point", BUILD_POINTS)
@pytest.mark.parametrize("mode", ["local", "remote"])
def test_crash_during_build(
    point: str, mode: I1Mode, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = HookStorage()
    w = Workload(tmp_path / "pcs.db", store, i1_mode=mode, immediate_purge=True)
    w.insert(6)
    w.pcs.build_batch()
    w.delete(b"\x00\x01")  # indexed: a tombstone in the open buffer
    w.insert(4)
    w.delete(b"\x00\x07")  # still in the buffer: removed outright
    # Deleted while its batch is closing: its payload is purged after the commit (#22)
    store.before["put_dict"] = lambda: w.delete(b"\x00\x08")

    reached = arm(monkeypatch, point)
    with pytest.raises(Crash):
        w.pcs.build_batch()
    assert reached[-1] == point
    before = dict(store._payloads)

    summary = w.restart()
    if point in ("build:after_payloads", "build:after_index"):
        assert summary["built"] == 1
        # QUESTIONS #5: the retried build re-uploaded the persisted ciphertext
        for rid, blob in before.items():
            if rid in store._payloads:
                assert store._payloads[rid] == blob
    if point == "build:after_index":
        assert summary["orphans"] == 1
    w.check()

    w.insert(3)  # and the store keeps working
    w.pcs.build_batch()
    w.pcs.consolidate()
    w.check()


@pytest.mark.parametrize("point", MERGE_POINTS)
@pytest.mark.parametrize("rekey", [False, True])
@pytest.mark.parametrize("mode", ["local", "remote"])
def test_crash_during_merge(
    point: str, rekey: bool, mode: I1Mode, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if point == "merge:after_payloads" and not rekey:
        pytest.skip("a merge uploads payloads only when rekeying")
    store = HookStorage()
    w = Workload(tmp_path / "pcs.db", store, i1_mode=mode, rekey_payloads=rekey, s=2)
    w.insert(6)
    w.pcs.build_batch()
    w.delete(b"\x00\x01")  # INS in index 1, DEL in index 2: they cancel in the merge
    w.delete(b"\x00\x02")
    w.insert(4)
    w.pcs.build_batch()
    w.insert(2)  # still in the open buffer during the crash

    reached = arm(monkeypatch, point)
    with pytest.raises(Crash):
        w.pcs.consolidate()
    assert point in reached
    rekey_before = w.pcs._state.rekey_map()
    payloads_before = dict(store._payloads)

    summary = w.restart()
    if point in ("merge:after_payloads", "merge:after_index"):
        assert summary["merged"] == 1
        if rekey:
            # QUESTIONS #5: the resumed merge used the persisted new rids and ciphertexts
            assert rekey_before
            for _, (new_rid, blob) in rekey_before.items():
                assert payloads_before[new_rid] == blob == store._payloads[new_rid]
                assert new_rid in directory(w.pcs)
    if point == "merge:after_index":
        assert summary["orphans"] == 1
    assert sorted(e.level for e in w.pcs._state.manifest()) == [1]
    w.check()
    assert w.deleted_rids and not (w.deleted_rids & cs_payloads(store))  # cancelled: purged

    w.insert(3)
    w.pcs.build_batch()
    w.pcs.consolidate()
    w.check()


def test_crash_partway_through_old_index_deletion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = HookStorage()
    w = Workload(tmp_path / "pcs.db", store, s=2)
    for _ in range(2):
        w.insert(3)
        w.pcs.build_batch()
    old = {e.meta.index_id for e in w.pcs._state.manifest()}
    reached = arm(monkeypatch, "gc:index_deleted")
    with pytest.raises(Crash):
        w.pcs.consolidate()
    assert reached.count("gc:index_deleted") == 1
    assert len(old & {i for i, _ in store._dicts}) == 1  # one deleted, one left
    w.restart()
    assert not old & {i for i, _ in store._dicts}
    w.check()


def test_a_restart_with_nothing_in_progress_changes_nothing(tmp_path: Path) -> None:
    store = HookStorage()
    w = Workload(tmp_path / "pcs.db", store)
    w.insert(5)
    w.pcs.build_batch()
    w.insert(2)
    summary = w.restart()
    assert summary == {"orphans": 0, "collected": 0, "built": 0, "merged": 0}
    assert w.pcs.stats()["open_tuples"] == 2  # buffered records stay buffered
    w.check()


def test_failed_build_leftover_is_removed_at_restart(tmp_path: Path) -> None:
    """The M4 note: an index upload from a failed build attempt, never in the manifest."""
    store = HookStorage()
    w = Workload(tmp_path / "pcs.db", store, i1_mode="remote")

    def fail() -> None:
        raise ConnectionError

    w.insert(3)
    calls = {"n": 0}

    def fail_second_dict() -> None:  # I2 is stored, then I1 fails
        calls["n"] += 1
        store.before["put_dict"] = fail

    store.before["put_dict"] = fail_second_dict
    with pytest.raises(ConnectionError):
        w.pcs.build_batch()
    (orphan,) = w.pcs._state.pending_indexes()
    assert orphan in {i for i, _ in store._dicts}
    summary = w.restart()
    assert summary["orphans"] == 1 and summary["built"] == 1
    assert orphan not in {i for i, _ in store._dicts}
    w.check()


def test_orphans_are_removed_before_resuming_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Startup deletes every orphan first, even if the resumed build then fails."""
    store = HookStorage()
    w = Workload(tmp_path / "pcs.db", store)
    w.insert(3)
    arm(monkeypatch, "build:after_index")
    with pytest.raises(Crash):
        w.pcs.build_batch()
    (orphan,) = w.pcs._state.pending_indexes()

    def fail() -> None:
        raise ConnectionError

    store.before["put_payloads"] = fail  # the resumed build fails at its first upload
    with pytest.raises(ConnectionError):
        w.restart()
    assert orphan not in {i for i, _ in store._dicts}
    assert w.pcs._state.pending_indexes() == []
    w.pcs.recover()  # a second start completes the build
    w.check()


# --- recover() and orphans, directly ------------------------------------------


def plant(store: HookStorage, index_id: bytes) -> None:
    store.put_dict(index_id, "I2", [(b"\x11" * 16, b"\x22" * 43)])
    store.put_dict(index_id, "I1", [(b"\x33" * 16, b"\x44" * 34)])


def test_recover_deletes_an_orphan_the_pcs_logged(tmp_path: Path) -> None:
    """An index the PCS logged before uploading, as every build and merge does, but never
    committed to the manifest: recover() deletes it from the CS."""
    store = HookStorage()
    w = Workload(tmp_path / "pcs.db", store)
    w.insert(3)
    w.pcs.build_batch()
    orphan = b"\xab" * 16
    w.pcs._state.add_pending_index(orphan, "merge")
    plant(store, orphan)
    assert orphan in {i for i, _ in store._dicts}

    summary = w.restart()
    assert summary["orphans"] == 1
    assert orphan not in {i for i, _ in store._dicts}
    w.check()
