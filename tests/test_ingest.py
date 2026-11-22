"""PCS ingest (P2 §7.1, §7.2, §9.1): §13.2 tests 4 (chain), 5 (flushes), 6 (resends) and
13 (delete authorization), plus refusals, dummy acks and the admin chain reset.

Each test runs in both I1 modes and both routing modes.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterator
from pathlib import Path

import pytest

from rangesse import envelope
from rangesse.encoding import Op, decode_payload
from rangesse.envelope import (
    SIG_DOMAIN,
    ZERO_HANDLE,
    AckError,
    AckStatus,
    EnvelopeBody,
)
from rangesse.pcs import core
from rangesse.pcs.ingest import FlushRejected
from rangesse.pcs.state import CLOSING, OPEN, RecordState
from rangesse.vehicle.client import Vehicle
from tests.p2_helpers import vid_of
from tests.p2_pcs import PCS_KEY, Net
from tests.pcs_helpers import NOW

MODES = [(m, r) for m in ("local", "remote") for r in ("all", "scoped")]


@pytest.fixture(params=MODES, ids=[f"{m}-{r}" for m, r in MODES])
def net(request: pytest.FixtureRequest) -> Iterator[Net]:
    mode, route = request.param
    n = Net(i1_mode=mode, route=route)
    yield n
    n.state.close()


def rewind(v: Vehicle, seq: int, last_hash: bytes) -> None:
    """Make a (test) vehicle reuse an old seq or a wrong chain: a misbehaving vehicle."""
    v._next_seq = seq
    v._last_hash = last_hash


def raw_wire(net: Net, v: Vehicle, body: EnvelopeBody) -> bytes:
    """Seal any body the vehicle signs, well formed or not."""
    signed = body.encode()
    pt = signed + net.keys[v.vid].sign(SIG_DOMAIN + signed)
    return envelope.seal(pt, PCS_KEY.public_bytes())


def is_dummy(wire: bytes, copy_digest: bytes, k_ack: bytes) -> bool:
    assert len(wire) == 93 and wire[:32] == copy_digest
    try:
        envelope.open_ack(k_ack, copy_digest, wire)
    except AckError:
        return True
    return False


# --- Accepting a record ----------------------------------------------------------------


def test_accepted_record_is_staged_in_the_rsu_region(net: Net) -> None:
    v = net.vehicle(1)
    ack = net.record(v, 2, speed=7, data=b"hello")
    assert ack.status is AckStatus.ACCEPTED and ack.handle != ZERO_HANDLE
    entry = net.state.by_handle(ack.handle)
    assert entry is not None
    assert (entry.vid, entry.seq, entry.rsu_id, entry.region_id) == (v.vid, 1, 2, 2)
    assert entry.state is RecordState.LIVE and entry.location == OPEN
    assert net.staged(2) == [(Op.INS, v.vid)] and net.staged(1) == []
    # Lookup by rid too (P2 §5.3), and the payload header carries seq
    assert net.state.directory_entries([entry.rid])[entry.rid].vid == v.vid
    with net.state.reader() as db:
        payload = db.execute("SELECT payload FROM buffer WHERE rid = ?", (entry.rid,)).fetchone()
    plain = decode_payload(payload[0], net.cfg.p)
    assert (plain.vid, plain.seq, plain.a, plain.data) == (v.vid, 1, 7, b"hello")
    assert [r.data for r in net.pcs.query(0, 15)] == [b"hello"]


def test_region_comes_from_the_registry_not_the_rsu_id() -> None:
    n = Net(regions={1: 50, 2: 50, 3: 7})
    v = n.vehicle(1)
    n.record(v, 1)
    n.record(v, 3)
    assert len(n.staged(50)) == 1 and len(n.staged(7)) == 1 and n.staged(1) == []
    n.state.close()


def test_speed_is_clamped(net: Net) -> None:
    v = net.vehicle(1)
    ack = net.record(v, 1, speed=300)
    entry = net.state.by_handle(ack.handle)
    assert entry is not None
    assert net.state.directory_entries([entry.rid])[entry.rid].a == net.cfg.m - 1
    assert net.pcs.stats()["clamped"] == 1


# --- Refusals: dummy acks, nothing ingested ------------------------------------------------


def test_refused_envelopes_get_dummy_acks(net: Net) -> None:
    good, stranger, revoked = net.vehicle(1), net.vehicle(2, register=False), net.vehicle(3)
    net.registry.revoke_vehicle(revoked.vid)
    copies = [
        good.seal_copy(good.record(NOW, 1, b"ok"), 1),
        stranger.seal_copy(stranger.record(NOW, 1, b""), 1),  # AUTH_FAILED: unknown
        revoked.seal_copy(revoked.record(NOW, 1, b""), 1),  # AUTH_FAILED: revoked
        good.seal_copy(good.record(NOW, 1, b""), 2),  # names RSU 2, forwarded by RSU 1
    ]
    garbage = bytes(envelope.W_ENV)  # OPEN_FAILED
    wires = [c.wire for c in copies] + [garbage]
    acks = net.flush(1, wires)
    assert len(acks) == len(wires) and {len(a) for a in acks} == {93}
    assert [a[:32] for a in acks] == [envelope.digest(w) for w in wires]
    assert not is_dummy(acks[0], copies[0].digest, copies[0].k_ack)
    for a, c in zip(acks[1:4], copies[1:4], strict=True):
        assert is_dummy(a, c.digest, c.k_ack)
    kinds = [r[1] for r in net.ingest.refusals()]
    assert sorted(kinds) == ["AUTH_FAILED", "AUTH_FAILED", "OPEN_FAILED"]
    assert net.alarms() == ["RSU_MISMATCH"]
    # Only the good record was ingested; the mismatched one was not recorded either
    assert net.chain_seqs(good.vid) == [1]
    assert net.chain_seqs(stranger.vid) == [] and net.chain_seqs(revoked.vid) == []
    assert len(net.staged(1)) == 1 and net.staged(2) == []


def test_revoked_vehicle_keeps_its_records(net: Net) -> None:
    v = net.vehicle(1)
    net.record(v, 1, data=b"before")
    net.registry.revoke_vehicle(v.vid)
    p = v.record(NOW, 1, b"after")
    copy = v.seal_copy(p, 1)
    (wire,) = net.flush(1, [copy.wire])
    assert is_dummy(wire, copy.digest, copy.k_ack)
    assert [r.data for r in net.pcs.query(0, 15)] == [b"before"]


# --- Format and content rejections (7.2 steps 3 and 7) ----------------------------------


def test_format_rejection_is_recorded_and_the_chain_continues(net: Net) -> None:
    v = net.vehicle(1)
    good = envelope.make_record(v.vid, 1, 1, NOW, 5, envelope.ZERO_HASH, bytes(32), b"ab")
    bad = dataclasses.replace(good, data=b"ab" + b"\x01" + bytes(989))  # padding not zero
    wire = raw_wire(net, v, bad)
    (ack,) = net.flush(1, [wire])
    plain = envelope.open_ack(bad.k_ack, envelope.digest(wire), ack)
    assert plain.status is AckStatus.REJECTED and plain.handle == ZERO_HANDLE
    assert net.chain_seqs(v.vid) == [1] and net.staged(1) == []
    # The same envelope again: the stored status, not DUPLICATE (SPEC-QUESTION 45)
    (again,) = net.flush(1, [wire])
    assert envelope.open_ack(bad.k_ack, envelope.digest(wire), again).status is AckStatus.REJECTED
    # The next record chains on the rejected one
    rewind(v, 2, envelope.record_hash(bad))
    assert net.record(v, 1).status is AckStatus.ACCEPTED
    assert net.alarms() == []


def test_data_longer_than_this_deployments_payload_is_rejected() -> None:
    n = Net(p=64)  # max_data_len = 32
    v = n.vehicle(1)
    assert n.record(v, 1, data=bytes(33)).status is AckStatus.REJECTED
    assert n.record(v, 1, data=bytes(32)).status is AckStatus.ACCEPTED
    n.state.close()


def test_ts_window(net: Net) -> None:
    v = net.vehicle(1)
    late = NOW - net.cfg.t_late_ms - 1
    early = NOW + net.cfg.t_skew_ms + 1
    assert net.record(v, 1, ts=late).status is AckStatus.REJECTED
    assert net.record(v, 1, ts=early).status is AckStatus.REJECTED
    assert net.record(v, 1, ts=NOW - net.cfg.t_late_ms).status is AckStatus.ACCEPTED
    assert net.chain_seqs(v.vid) == [1, 2, 3] and len(net.staged(1)) == 1


# --- Test 4: the chain ------------------------------------------------------------------


def test_chain_in_order(net: Net) -> None:
    v = net.vehicle(1)
    for i in range(5):
        assert net.record(v, 1 + i % 3).status is AckStatus.ACCEPTED
    assert net.chain_seqs(v.vid) == [1, 2, 3, 4, 5] and net.gaps(v.vid) == []
    assert net.alarms() == []


def test_chain_out_of_order_opens_and_closes_gaps(net: Net) -> None:
    v = net.vehicle(1)
    ps = [v.record(NOW, i, b"") for i in range(5)]
    copies = {p.seq: v.seal_copy(p, 1) for p in ps}
    net.flush(1, [copies[4].wire])
    assert net.gaps(v.vid) == [1, 2, 3]
    net.flush(1, [copies[2].wire, copies[5].wire])
    assert net.gaps(v.vid) == [1, 3]
    net.flush(1, [copies[1].wire])
    assert net.gaps(v.vid) == [3]
    net.flush(1, [copies[3].wire])
    assert net.gaps(v.vid) == [] and net.chain_seqs(v.vid) == [1, 2, 3, 4, 5]
    assert net.alarms() == []
    with net.state.reader() as db:
        assert db.execute("SELECT COUNT(*) FROM expectations").fetchone()[0] == 0


def test_gap_timeout_after_g(net: Net) -> None:
    v = net.vehicle(1)
    p1, p2, p3 = (v.record(NOW, 1, b"") for _ in range(3))
    net.send(v, p1, 1)
    net.send(v, p3, 3)  # seq 2 is missing
    assert net.gaps(v.vid) == [2]
    net.now_ms += 599_999
    assert net.ingest.check_gaps() == 0
    net.now_ms += 1
    assert net.ingest.check_gaps() == 1
    (alarm,) = net.state.alarms()
    assert (alarm.kind, alarm.vid, alarm.seq) == ("GAP_TIMEOUT", v.vid, 2)
    assert alarm.detail == "neighbouring RSUs 1,3"
    assert net.ingest.check_gaps() == 0  # raised once
    net.send(v, p2, 2)  # it arrives late: the gap closes
    assert net.gaps(v.vid) == []


def test_chain_break_against_the_predecessor(net: Net) -> None:
    v = net.vehicle(1)
    net.record(v, 1)
    rewind(v, 2, b"\x07" * 32)
    assert net.record(v, 1).status is AckStatus.REJECTED
    assert net.alarms() == ["CHAIN_BREAK"]
    assert net.chain_seqs(v.vid) == [1, 2]  # recorded, so the chain continues past it


def test_chain_break_against_the_successor_is_still_processed(net: Net) -> None:
    v = net.vehicle(1)
    p1 = v.record(NOW, 1, b"real")
    p2 = v.record(NOW, 1, b"")
    net.send(v, p2, 1)  # says what seq 1 must hash to
    other = net.vehicle(1)  # same key, fresh state: signs a different seq 1
    p1_alt = other.record(NOW, 1, b"other")
    assert p1_alt.seq == 1 and p1_alt.record_hash != p1.record_hash
    _, ack = net.send(other, p1_alt, 1)
    assert ack.status is AckStatus.ACCEPTED  # 6.3 alarms but processes
    assert net.alarms() == ["CHAIN_BREAK"] and net.gaps(v.vid) == []


def test_equivocation(net: Net) -> None:
    v = net.vehicle(1)
    first = net.record(v, 1, data=b"first")
    rewind(v, 1, envelope.ZERO_HASH)
    assert net.record(v, 2, data=b"second").status is AckStatus.REJECTED
    assert net.alarms() == ["EQUIVOCATION"]
    assert [r.data for r in net.pcs.query(0, 15)] == [b"first"]
    with net.state.reader() as db:
        stored = db.execute("SELECT handle FROM chain WHERE vid = ?", (v.vid,)).fetchone()[0]
    assert stored == first.handle  # the first record stays


def test_gap_too_large_blocks_until_reset(net: Net) -> None:
    v = net.vehicle(1)
    net.record(v, 1)
    rewind(v, 1027, b"\x01" * 32)  # 1,025 missing seqs
    assert net.record(v, 1).status is AckStatus.REJECTED
    assert net.alarms() == ["GAP_TOO_LARGE"] and net.chain_seqs(v.vid) == [1]
    assert net.gaps(v.vid) == []  # nothing recorded, no gaps opened
    rewind(v, 1028, b"\x01" * 32)
    assert net.record(v, 1).status is AckStatus.REJECTED  # still blocked
    # 1,024 missing is allowed
    w = net.vehicle(2)
    rewind(w, 1025, b"\x02" * 32)
    assert net.record(w, 1).status is AckStatus.ACCEPTED and len(net.gaps(w.vid)) == 1024
    # The operator resets v's chain: seq 2000 is the next expected one
    net.ingest.reset_vehicle_chain(v.vid, 2000)
    assert net.alarms()[-1] == "CHAIN_RESET"
    rewind(v, 1999, b"\x03" * 32)
    assert net.record(v, 1).status is AckStatus.REJECTED  # below the reset point
    rewind(v, 2000, b"\x03" * 32)  # any prev_hash: there is no predecessor to check
    assert net.record(v, 1).status is AckStatus.ACCEPTED
    assert net.record(v, 1).status is AckStatus.ACCEPTED  # 2001 chains on 2000
    assert net.chain_seqs(v.vid) == [1, 2000, 2001] and net.gaps(v.vid) == []
    with pytest.raises(ValueError):
        net.ingest.reset_vehicle_chain(v.vid, 0)


def test_reset_closes_gaps_and_expectations(net: Net) -> None:
    v = net.vehicle(1)
    ps = [v.record(NOW, 1, b"") for _ in range(4)]
    net.send(v, ps[3], 1)
    assert net.gaps(v.vid) == [1, 2, 3]
    net.ingest.reset_vehicle_chain(v.vid, 5)
    assert net.gaps(v.vid) == []
    with net.state.reader() as db:
        assert db.execute("SELECT COUNT(*) FROM expectations").fetchone()[0] == 0
    net.now_ms += 10**9
    assert net.ingest.check_gaps() == 0


# --- Test 5: flushes ----------------------------------------------------------------------


def test_retried_flush_gets_identical_acks(net: Net) -> None:
    v, stranger = net.vehicle(1), net.vehicle(2, register=False)
    wires = [v.seal_copy(v.record(NOW, i, b""), 1).wire for i in range(3)]
    wires.append(stranger.seal_copy(stranger.record(NOW, 1, b""), 1).wire)
    fid = b"\xaa" * 16
    first = net.flush(1, wires, fid)
    assert net.flush(1, wires, fid) == first  # dummy ack included, byte for byte
    assert net.flush(1, wires[:1], fid) == first  # same id: stored acks, nothing re-read
    assert len(net.staged(1)) == 3
    # Keyed by (rsu_id, flush_id): RSU 2 may use the same id
    w2 = v.seal_copy(v.record(NOW, 1, b""), 2).wire
    assert len(net.flush(2, [w2], fid)) == 1 and len(net.staged(2)) == 1


def test_flush_naming_another_rsu_is_rejected(net: Net) -> None:
    v = net.vehicle(1)
    w = v.seal_copy(v.record(NOW, 1, b""), 1).wire
    with pytest.raises(FlushRejected):
        net.ingest.flush(net.rsus[1], 2, b"\x01" * 16, [w])
    with pytest.raises(FlushRejected):
        net.ingest.flush(net.rsus[1], 1, b"\x01" * 15, [w])
    assert net.chain_seqs(v.vid) == []


class Crash(Exception):
    pass


@pytest.mark.parametrize("point", ["ingest:before_commit", "ingest:after_commit"])
def test_retried_flush_after_a_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, point: str
) -> None:
    n = Net(tmp_path / "pcs.sqlite")
    v = n.vehicle(1)
    old = n.vehicle(2)
    n.record(old, 1)  # an earlier record, already durable
    wires = [v.seal_copy(v.record(NOW, i, b""), 1).wire for i in range(3)]

    def hook(name: str) -> None:
        if name == point:
            raise Crash(name)

    monkeypatch.setattr(core, "crash_point", hook)
    with pytest.raises(Crash):
        n.flush(1, wires, b"\x05" * 16)
    monkeypatch.setattr(core, "crash_point", lambda name: None)
    n.restart()
    if point == "ingest:before_commit":
        # Nothing was durable and no ack was sent: the retry processes it afresh
        assert n.chain_seqs(v.vid) == [] and len(n.staged(1)) == 1
    else:
        assert n.chain_seqs(v.vid) == [1, 2, 3]
    acks = n.flush(1, wires, b"\x05" * 16)
    assert len(acks) == 3
    assert n.flush(1, wires, b"\x05" * 16) == acks
    statuses = [
        envelope.open_ack(c.k_ack, c.digest, a).status
        for c, a in zip([p.copies[0] for p in v.unacked()], acks, strict=True)
    ]
    assert statuses == [AckStatus.ACCEPTED] * 3
    assert n.chain_seqs(v.vid) == [1, 2, 3] and len(n.staged(1)) == 4
    n.state.close()


def test_no_ack_before_commit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The acks are computed inside the transaction, but returned only after it commits:
    a crash before the commit leaves no trace of the flush at all."""
    n = Net(tmp_path / "pcs.sqlite")
    v = n.vehicle(1)
    w = v.seal_copy(v.record(NOW, 1, b""), 1).wire

    def hook(name: str) -> None:
        if name == "ingest:before_commit":
            raise Crash(name)

    monkeypatch.setattr(core, "crash_point", hook)
    with pytest.raises(Crash):
        n.flush(1, [w], b"\x09" * 16)
    assert n.chain_seqs(v.vid) == [] and n.staged(1) == []
    with n.state.reader() as db:
        assert db.execute("SELECT COUNT(*) FROM flush_log").fetchone()[0] == 0
    n.state.close()


# --- Test 6: resends -----------------------------------------------------------------------


def test_resend_through_a_second_rsu_is_ingested_once(net: Net) -> None:
    v = net.vehicle(1)
    p = v.record(NOW, 9, b"once")
    c1, c2 = v.seal_copy(p, 1), v.seal_copy(p, 2)
    (a1,) = net.flush(1, [c1.wire])
    (a2,) = net.flush(2, [c2.wire])
    ack1 = envelope.open_ack(c1.k_ack, c1.digest, a1)
    ack2 = envelope.open_ack(c2.k_ack, c2.digest, a2)
    assert (ack1.status, ack2.status) == (AckStatus.ACCEPTED, AckStatus.DUPLICATE)
    assert ack1.handle == ack2.handle
    assert [r.data for r in net.pcs.query(0, 15)] == [b"once"]
    assert len(net.staged(1)) == 1 and net.staged(2) == []
    # The record's RSU is the one whose copy was ingested
    entry = net.state.by_handle(ack1.handle)
    assert entry is not None and entry.rsu_id == 1
    # Both copies in one flush, from the same RSU: one ingest, one duplicate
    q = v.record(NOW, 9, b"twice")
    d1, d2 = v.seal_copy(q, 3), v.seal_copy(q, 3)
    b1, b2 = net.flush(3, [d1.wire, d2.wire])
    s1 = envelope.open_ack(d1.k_ack, d1.digest, b1)
    s2 = envelope.open_ack(d2.k_ack, d2.digest, b2)
    assert (s1.status, s2.status) == (AckStatus.ACCEPTED, AckStatus.DUPLICATE)
    assert s1.handle == s2.handle


# --- Test 13: delete authorization, and tombstones in the record's own region ---------------


def test_delete_authorization(net: Net) -> None:
    a, b = net.vehicle(1), net.vehicle(2)
    ha = net.record(a, 1).handle
    hb = net.record(b, 1).handle
    refused = net.delete(a, hb, 1)
    assert refused.status is AckStatus.DELETE_REFUSED and refused.handle == ZERO_HANDLE
    assert net.delete(a, b"\x00" * 16, 1).status is AckStatus.DELETE_REFUSED  # unknown
    ok = net.delete(a, ha, 2)
    assert (ok.status, ok.handle) == (AckStatus.DELETED, ha)
    assert net.delete(a, ha, 1).status is AckStatus.DELETE_REFUSED  # already deleted
    assert sorted(r.vid for r in net.pcs.query(0, 15)) == [b.vid]


def test_tombstone_goes_to_the_records_own_region(net: Net) -> None:
    vs = [net.vehicle(i) for i in range(2)]
    handles = [net.record(vs[i % 2], 1, data=bytes([i])).handle for i in range(4)]
    built = net.pcs.build_region(1, force=True)  # 4 tuples from 2 vids: qualifies
    assert built is not None
    entry = net.state.by_handle(handles[0])
    assert entry is not None and entry.location == built.index_id.hex()
    # Deleted through RSU 3 (region 3): the tombstone goes to region 1, as vehicle 0's
    assert net.delete(vs[0], handles[0], 3).status is AckStatus.DELETED
    assert net.staged(1) == [(Op.DEL, vs[0].vid)] and net.staged(3) == []
    after = net.state.by_handle(handles[0])
    assert after is not None and after.state is RecordState.DELETE_PENDING
    assert sorted(r.data for r in net.pcs.query(0, 15)) == [b"\x01", b"\x02", b"\x03"]


def test_delete_while_closing_gets_a_tombstone(net: Net) -> None:
    vs = [net.vehicle(i) for i in range(2)]
    handles = [net.record(vs[i % 2], 1).handle for i in range(4)]
    net.state.close_batch(1, 4)  # as if a build had started
    entry = net.state.by_handle(handles[1])
    assert entry is not None and entry.location == CLOSING
    assert net.delete(vs[1], handles[1], 2).status is AckStatus.DELETED
    assert net.staged(1) == [(Op.DEL, vs[1].vid)]


def test_duplicate_delete_returns_its_stored_result(net: Net) -> None:
    v = net.vehicle(1)
    h = net.record(v, 1).handle
    p = v.delete(h, NOW)
    c1, c2 = v.seal_copy(p, 1), v.seal_copy(p, 2)
    (a1,) = net.flush(1, [c1.wire])
    (a2,) = net.flush(2, [c2.wire])
    assert envelope.open_ack(c1.k_ack, c1.digest, a1).status is AckStatus.DELETED
    second = envelope.open_ack(c2.k_ack, c2.digest, a2)
    assert (second.status, second.handle) == (AckStatus.DELETED, h)  # not DUPLICATE


def test_delete_by_vid(net: Net) -> None:
    a, b = net.vehicle(1), net.vehicle(2)
    for _ in range(3):
        net.record(a, 1)
    net.record(b, 1, data=b"b")
    assert net.pcs.delete_by_vid(a.vid) == 3
    assert [r.data for r in net.pcs.query(0, 15)] == [b"b"]
    assert net.pcs.delete_by_vid(a.vid) == 0


def test_direct_ingest_is_off_by_default(net: Net) -> None:
    with pytest.raises(core.DirectIngestDisabled):
        net.pcs.insert(vid_of(1), NOW, 1, b"")
    assert not net.cfg.direct_ingest


def test_second_delete_of_an_indexed_record_is_refused(net: Net) -> None:
    """A DELETE_PENDING record (indexed, tombstone written) refuses a second, distinct DELETE
    envelope; the flush still succeeds and nothing changes."""
    vs = [net.vehicle(i) for i in range(2)]
    handles = [net.record(vs[i % 2], 1).handle for i in range(4)]
    assert net.pcs.build_region(1, force=True) is not None
    assert net.delete(vs[0], handles[0], 1).status is AckStatus.DELETED
    again = net.delete(vs[0], handles[0], 2)  # a new seq, so not a duplicate
    assert (again.status, again.handle) == (AckStatus.DELETE_REFUSED, ZERO_HANDLE)
    assert net.staged(1) == [(Op.DEL, vs[0].vid)]  # one tombstone only
