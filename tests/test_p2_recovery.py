"""P2 §13.2 test 14: P1 test 8 extended with crashes during flush handling and batching.

A crash is an exception from rangesse.pcs.core.crash_point. The PCS is dropped and reopened on
the same SQLite file; the CS (in memory) lives on. After recovery: every acknowledged record is
there, no deleted record is back, the CS matches the state (P1 7.6), the batching invariant
holds, every index stays in its region, and a retried flush gets the acks it would have got.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from rangesse import envelope
from rangesse.envelope import AckStatus
from rangesse.pcs import core
from tests.p2_pcs import Net
from tests.pcs_helpers import NOW, check_cs_matches_state, index_tuples

BUILD_POINTS = ["build:after_payloads", "build:after_index", "build:after_commit"]
MERGE_POINTS = ["merge:after_index", "merge:after_commit", "gc:index_deleted", "gc:before_purge"]
FLUSH_POINTS = ["ingest:before_commit", "ingest:after_commit"]
MODES = [("local", "all"), ("remote", "scoped")]


class Crash(Exception):
    pass


def arm(monkeypatch: pytest.MonkeyPatch, point: str) -> list[str]:
    reached: list[str] = []

    def hook(name: str) -> None:
        reached.append(name)
        if name == point and reached.count(point) == 1:
            raise Crash(point)

    monkeypatch.setattr(core, "crash_point", hook)
    return reached


class Fleet:
    """Vehicles sending through a Net, remembering what their acks said."""

    def __init__(self, net: Net, n: int = 4) -> None:
        self.net = net
        self.vs = [net.vehicle(i) for i in range(n)]
        self.live: dict[bytes, bytes] = {}  # data -> handle, acknowledged
        self.deleted: set[bytes] = set()
        self.count = 0

    def send(self, rsu: int, n: int) -> None:
        for _ in range(n):
            data = self.count.to_bytes(2, "big")
            v = self.vs[self.count % len(self.vs)]
            ack = self.net.record(v, rsu, speed=self.count % 16, data=data)
            assert ack.status is AckStatus.ACCEPTED
            self.live[data] = ack.handle
            self.count += 1

    def delete(self, data: bytes, rsu: int) -> None:
        handle = self.live[data]
        owner = next(v for v in self.vs if self.net.state.by_handle(handle).vid == v.vid)  # type: ignore[union-attr]
        assert self.net.delete(owner, handle, rsu).status is AckStatus.DELETED
        del self.live[data]
        self.deleted.add(data)

    def check(self) -> None:
        net = self.net
        assert sorted(r.data for r in net.pcs.query(0, 15)) == sorted(self.live)
        check_cs_matches_state(net.pcs, net.store)
        net.check_invariant()
        for e in net.state.manifest():
            rids = {t.rid for t in index_tuples(net.pcs, net.store, e.meta.index_id)}
            assert {d.region_id for d in net.state.directory_entries(rids).values()} == {
                e.region_id
            }


def make(tmp_path: Path, mode: tuple[str, str]) -> tuple[Net, Fleet]:
    net = Net(tmp_path / "pcs.sqlite", n_min=4, k_min=2, b_max=6, s=2,
              i1_mode=mode[0], route=mode[1])  # fmt: skip
    return net, Fleet(net)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("point", BUILD_POINTS)
def test_crash_during_a_region_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: tuple[str, str], point: str
) -> None:
    net, fleet = make(tmp_path, mode)
    fleet.send(1, 4)
    fleet.send(2, 3)  # region 2 stays below n_min
    reached = arm(monkeypatch, point)
    with pytest.raises(Crash):
        net.pcs.build_all(force=True)
    assert point in reached
    monkeypatch.setattr(core, "crash_point", lambda name: None)
    result = net.restart()
    assert result["built"] == (0 if point == "build:after_commit" else 1)
    assert [e.region_id for e in net.state.manifest()] == [1]
    assert len(net.staged(2)) == 3  # the other region was never touched
    fleet.check()
    net.state.close()


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("point", MERGE_POINTS)
def test_crash_during_a_region_merge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: tuple[str, str], point: str
) -> None:
    net, fleet = make(tmp_path, mode)
    fleet.send(1, 4)
    fleet.send(2, 4)
    net.pcs.build_all(force=True)  # one index in each region
    fleet.delete(b"\x00\x01", 3)  # a tombstone in region 1, carried by RSU 3
    fleet.send(1, 3)
    net.pcs.build_all(force=True)  # region 1's second index: 1 DEL + 3 INS
    # The merge of region 1 cancels the pair and purges the payload
    reached = arm(monkeypatch, point)
    with pytest.raises(Crash):
        net.pcs.consolidate()
    assert point in reached
    monkeypatch.setattr(core, "crash_point", lambda name: None)
    net.restart()
    net.pcs.consolidate()
    net.pcs.collect_garbage()
    fleet.check()
    net.state.close()


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("point", FLUSH_POINTS)
def test_crash_during_flush_handling_with_deletes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: tuple[str, str], point: str
) -> None:
    net, fleet = make(tmp_path, mode)
    fleet.send(1, 4)
    net.pcs.build_all(force=True)
    # One flush: two new records and a delete of an indexed record
    v = fleet.vs[0]
    handle = fleet.live[b"\x00\x00"]
    pending = [v.record(NOW, 3, b"n1"), v.record(NOW, 4, b"n2"), v.delete(handle, NOW)]
    copies = [v.seal_copy(p, 2) for p in pending]
    fid = b"\x33" * 16
    reached = arm(monkeypatch, point)
    with pytest.raises(Crash):
        net.flush(2, [c.wire for c in copies], fid)
    assert point in reached
    monkeypatch.setattr(core, "crash_point", lambda name: None)
    net.restart()
    acks = net.flush(2, [c.wire for c in copies], fid)  # the RSU retries the same flush
    assert net.flush(2, [c.wire for c in copies], fid) == acks
    got = [envelope.open_ack(c.k_ack, c.digest, a) for c, a in zip(copies, acks, strict=True)]
    assert [a.status for a in got] == [AckStatus.ACCEPTED, AckStatus.ACCEPTED, AckStatus.DELETED]
    fleet.live[b"n1"], fleet.live[b"n2"] = got[0].handle, got[1].handle
    del fleet.live[b"\x00\x00"]
    fleet.check()
    # The tombstone is in region 1, the record's region, not region 2
    assert [op.name for op, _ in net.staged(1)] == ["DEL"]
    net.state.close()
