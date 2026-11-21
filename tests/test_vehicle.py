"""The vehicle client: seq and chain state, fresh k_ack per copy, resends, acks (P2 §5)."""

from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from rangesse import envelope
from rangesse.config import Config
from rangesse.crypto import SigningKey
from rangesse.envelope import ZERO_HASH, AckError, AckPlain, AckStatus, EnvType
from rangesse.vehicle.client import Vehicle
from tests.p2_helpers import World, vid_of


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


class FakeRadio:
    """Records submissions; acks are planted by the test."""

    def __init__(self) -> None:
        self.sent: list[tuple[int, bytes]] = []
        self.acks: dict[tuple[int, bytes], bytes] = {}

    def submit(self, rsu_id: int, wire: bytes) -> bytes:
        self.sent.append((rsu_id, wire))
        return envelope.digest(wire)

    def get_ack(self, rsu_id: int, digest: bytes) -> bytes | None:
        return self.acks.get((rsu_id, digest))


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    w = World(tmp_path, Config(resend_after_s=30.0))
    yield w
    w.close()


def make(world: World, clock: Clock) -> Vehicle:
    key = SigningKey.generate()
    world.registry.register_vehicle(vid_of(1), key.public_bytes())
    return Vehicle(vid_of(1), key, world.pcs_key.public_bytes(), world.cfg, clock=clock)


def opened(world: World, wire: bytes) -> envelope.Opened:
    return envelope.open_envelope(wire, world.pcs_key, world.registry.active_key)


def test_seq_and_chain_across_records_and_deletes(world: World) -> None:
    v = make(world, Clock())
    a = v.record(1, 10, b"a")
    b = v.delete(bytes(16), 2)
    c = v.record(3, 30, b"c")
    assert (a.seq, b.seq, c.seq, v.next_seq) == (1, 2, 3, 4)
    assert a.prev_hash == ZERO_HASH
    assert b.prev_hash == a.record_hash and c.prev_hash == b.record_hash
    for p in (a, b, c):
        o = opened(world, v.seal_copy(p, 7).wire)
        assert o.body.seq == p.seq and o.body.prev_hash == p.prev_hash
        assert o.record_hash == p.record_hash and envelope.format_error(o.body) is None
    assert opened(world, v.seal_copy(b, 7).wire).body.type == EnvType.DELETE


def test_an_unencodable_record_takes_no_seq(world: World) -> None:
    v = make(world, Clock())
    with pytest.raises(ValueError):
        v.record(1, 70_000, b"x")  # speed is a uint16
    with pytest.raises(ValueError):
        v.record(1, 1, bytes(993))
    with pytest.raises(ValueError):
        v.delete(bytes(15), 1)
    assert v.record(1, 1, b"").seq == 1


def test_resend_keeps_content_with_new_rsu_and_k_ack(world: World) -> None:
    v = make(world, Clock())
    p = v.record(1234, 88, b"payload")
    first, second = v.seal_copy(p, 1), v.seal_copy(p, 2)
    a, b = opened(world, first.wire).body, opened(world, second.wire).body
    assert (a.rsu_id, b.rsu_id) == (1, 2)
    assert a.k_ack == first.k_ack and b.k_ack == second.k_ack and a.k_ack != b.k_ack
    assert replace(a, rsu_id=0, k_ack=bytes(32)) == replace(b, rsu_id=0, k_ack=bytes(32))
    assert envelope.record_hash(a) == envelope.record_hash(b) == p.record_hash
    assert first.digest != second.digest


def test_k_ack_is_fresh_for_every_copy(world: World) -> None:
    v = make(world, Clock())
    keys = set()
    for i in range(30):
        p = v.record(i, 1, b"")
        for rsu in (1, 1, 2):  # even two copies to the same RSU
            keys.add(v.seal_copy(p, rsu).k_ack)
    assert len(keys) == 90


def test_due_for_resend_after_a(world: World) -> None:
    clock = Clock()
    v = make(world, clock)
    radio = FakeRadio()
    p = v.record(1, 1, b"")
    assert v.due_for_resend() == [p]  # never sent
    v.send(p, 1, radio)
    clock.t = 29.9
    assert v.due_for_resend() == []
    clock.t = 30.0
    assert v.due_for_resend() == [p]


def test_resend_goes_to_another_rsu_or_waits(world: World) -> None:
    clock = Clock()
    v = make(world, clock)
    radio = FakeRadio()
    p = v.record(1, 1, b"")
    v.send(p, 1, radio)
    clock.t = 31
    assert v.resend_due(radio, [1]) == []  # only the same RSU in reach: wait
    sent = v.resend_due(radio, [1, 5, 6])
    assert [c.rsu_id for c in sent] == [5] and radio.sent[-1][0] == 5
    clock.t = 40
    assert v.resend_due(radio, [5, 6]) == []  # A has not passed since the resend
    clock.t = 61.5
    assert [c.rsu_id for c in v.resend_due(radio, [5, 6])] == [6]


def test_ack_settles_the_envelope(world: World) -> None:
    clock = Clock()
    v = make(world, clock)
    radio = FakeRadio()
    p = v.record(1, 1, b"")
    c1 = v.send(p, 1, radio)
    clock.t = 31
    (c2,) = v.resend_due(radio, [2])
    handle = bytes(range(16))
    # The ack for the first copy arrives at RSU 1; RSU 2 answers DUPLICATE later
    radio.acks[(1, c1.digest)] = envelope.seal_ack(
        c1.k_ack, c1.digest, AckPlain(AckStatus.ACCEPTED, v.vid, 1, handle)
    )
    assert v.poll_acks(radio, [2]) == []  # RSU 1 is out of reach
    got = v.poll_acks(radio, [1, 2])
    assert [a.status for a in got] == [AckStatus.ACCEPTED]
    assert p.done and v.unacked() == [] and v.handle_of(1) == handle
    clock.t = 100
    assert v.due_for_resend() == [] and v.resend_due(radio, [3]) == []
    assert c2.rsu_id == 2


def test_acks_for_another_envelope_are_refused(world: World) -> None:
    v = make(world, Clock())
    radio = FakeRadio()
    p, q = v.record(1, 1, b""), v.record(2, 2, b"")
    cp, cq = v.send(p, 1, radio), v.send(q, 1, radio)
    # Right key and digest, but naming another seq or vid
    wrongs = (
        AckPlain(AckStatus.ACCEPTED, v.vid, 2, bytes(16)),
        AckPlain(AckStatus.ACCEPTED, vid_of(9), 1, bytes(16)),
    )
    for wrong in wrongs:
        with pytest.raises(AckError):
            v.accept_ack(p, cp, envelope.seal_ack(cp.k_ack, cp.digest, wrong))
    # Sealed under the other copy's key
    radio.acks[(1, cp.digest)] = envelope.seal_ack(
        cq.k_ack, cp.digest, AckPlain(AckStatus.ACCEPTED, v.vid, 1, bytes(16))
    )
    assert v.poll_acks(radio, [1]) == [] and not p.done


def test_rejected_record_has_no_handle(world: World) -> None:
    v = make(world, Clock())
    radio = FakeRadio()
    p = v.record(1, 1, b"")
    c = v.send(p, 1, radio)
    rejected = AckPlain(AckStatus.REJECTED, v.vid, 1, bytes(16))
    v.accept_ack(p, c, envelope.seal_ack(c.k_ack, c.digest, rejected))
    assert p.done and v.handle_of(1) is None


def test_max_resends_then_undelivered(tmp_path: Path) -> None:
    w = World(tmp_path, Config(resend_after_s=30.0, max_resends=2))
    clock = Clock()
    v = make(w, clock)
    radio = FakeRadio()
    p = v.record(1, 1, b"")
    q = v.record(2, 2, b"")
    v.send(p, 1, radio)
    v.send(q, 1, radio)
    for t, rsu in ((30, 2), (60, 3)):  # two resends allowed
        clock.t = t
        assert [c.rsu_id for c in v.resend_due(radio, [rsu])] == [rsu, rsu]
    # q is acked in time; p never is
    cq = q.copies[-1]
    plain = AckPlain(AckStatus.ACCEPTED, v.vid, 2, bytes(16))
    v.accept_ack(q, cq, envelope.seal_ack(cq.k_ack, cq.digest, plain))
    clock.t = 89.9
    assert v.due_for_resend() == [] and v.undelivered == {}
    clock.t = 90
    assert v.resend_due(radio, [4]) == []
    assert v.undelivered == {1: p} and v.unacked() == [] and len(p.copies) == 3
    sent = len(radio.sent)
    clock.t = 1000
    assert v.resend_due(radio, [5]) == [] and len(radio.sent) == sent
    assert v.poll_acks(radio, [1, 2, 3]) == []  # an undelivered envelope is not polled
    # The seq stays used: the next record chains on it, so the PCS sees the gap
    r = v.record(3, 3, b"")
    assert r.seq == 3 and r.prev_hash == q.record_hash
    w.close()


def test_max_resends_zero(tmp_path: Path) -> None:
    w = World(tmp_path, Config(resend_after_s=30.0, max_resends=0))
    clock = Clock()
    v = make(w, clock)
    p = v.record(1, 1, b"")
    v.send(p, 1, FakeRadio())
    clock.t = 30
    assert v.due_for_resend() == [] and v.undelivered == {1: p}
    w.close()
