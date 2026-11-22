"""The RSU, P2 §6 rules one by one, and §13.2 test 11 (RSU trace and the import rule).

The PCS side of a flush is a stub here; the real one arrives with P2-M3.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import random
import subprocess
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from rangesse import crypto, envelope
from rangesse.config import Config
from rangesse.envelope import AckPlain, AckStatus, AuthFailed, OpenFailed
from rangesse.rsu import node as rsu_node
from rangesse.rsu.node import ACK_LEN, W_ENV, RsuNode, SizeRejected
from rangesse.rsu.server import HttpPcsLink, create_app, read_token_hash, token_hash
from rangesse.rsu.state import RsuState
from rangesse.rsu.trace import EVENTS, TRACE_FIELDS, RsuTrace, read_trace
from rangesse.vehicle.http import HttpRadio, RadioError
from tests.p2_helpers import World
from tests.servers import serving

RSU_ROOT = Path(__file__).resolve().parent.parent / "rangesse" / "rsu"


class Clock:
    def __init__(self, t: float = 1000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def env(i: int) -> bytes:
    """An opaque W_env-byte envelope; the RSU cannot tell it from a real one."""
    return hashlib.sha256(i.to_bytes(8, "big")).digest() * (W_ENV // 32) + bytes(W_ENV % 32)


def d(body: bytes) -> bytes:
    return hashlib.sha256(body).digest()


def fake_ack(digest: bytes, tag: int = 0) -> bytes:
    return digest + bytes([tag]) * (ACK_LEN - 32)


class StubPcs:
    """Acks every envelope (or the ones chosen), or fails on demand."""

    def __init__(self) -> None:
        self.calls: list[tuple[int, bytes, list[bytes]]] = []
        self.fail = False
        self.skip: set[bytes] = set()  # digests not acked
        self.extra: list[bytes] = []  # extra acks to return
        self.during: list[object] = []  # callbacks run while the flush is in flight

    def flush(self, rsu_id: int, flush_id: bytes, envelopes: Sequence[bytes]) -> list[bytes]:
        self.calls.append((rsu_id, flush_id, list(envelopes)))
        for cb in self.during:
            cb()  # type: ignore[operator]
        if self.fail:
            raise ConnectionError("PCS unreachable")
        return [fake_ack(d(e)) for e in envelopes if d(e) not in self.skip] + self.extra


class Rig:
    def __init__(self, path: Path, **cfg: object) -> None:
        base: dict[str, object] = {
            "flush_interval_s": 10.0,
            "n_flush": 5,
            "flush_timeout_s": 30.0,
            "ack_retention_s": 600.0,
            "test_mode": True,
        }
        self.cfg = Config(**{**base, **cfg})  # type: ignore[arg-type]
        self.path = path
        self.clock = Clock()
        self.pcs = StubPcs()
        self.state = RsuState(path / "rsu.sqlite")
        self.trace = RsuTrace(path / "rsu.jsonl", clock=self.clock)
        self.node = RsuNode(7, self.cfg, self.state, self.pcs, self.trace, self.clock,
                            random.Random(5))  # fmt: skip

    def restart(self) -> None:
        self.state.close()
        self.state = RsuState(self.path / "rsu.sqlite")
        self.node = RsuNode(7, self.cfg, self.state, self.pcs, self.trace, self.clock,
                            random.Random(6))  # fmt: skip

    def close(self) -> None:
        self.state.close()
        self.trace.close()


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    r = Rig(tmp_path)
    yield r
    r.close()


# --- Rule 1: submit ---------------------------------------------------------------------


def test_submit_answers_the_digest_and_stores(rig: Rig) -> None:
    assert rig.node.submit(env(1), "s1") == d(env(1))
    assert rig.state.counts() == {"waiting": 1, "in_flush": 0, "acks": 0}
    assert rig.node.fetch_unsent() == [env(1)]


@pytest.mark.parametrize("size", [0, 1, W_ENV - 1, W_ENV + 1, 4096])
def test_size_rejection(rig: Rig, size: int) -> None:
    with pytest.raises(SizeRejected):
        rig.node.submit(bytes(size), "s1")
    assert rig.state.counts()["waiting"] == 0
    last = rig.trace.records[-1]
    assert (last["event"], last["status"], last["bytes"]) == ("submit", "rejected", size)


def test_duplicate_digest_is_stored_once(rig: Rig) -> None:
    assert rig.node.submit(env(1), "a") == rig.node.submit(env(1), "b")
    assert rig.state.counts()["waiting"] == 1
    assert [r["status"] for r in rig.trace.records] == ["stored", "duplicate"]
    # Held while in a flush too
    rig.pcs.fail = True
    rig.clock.t += 10
    rig.node.tick()
    rig.node.submit(env(1), "c")
    assert rig.state.counts() == {"waiting": 0, "in_flush": 1, "acks": 0}


# --- Rule 2: flush --------------------------------------------------------------------


def test_flush_every_t(rig: Rig) -> None:
    for i in range(3):
        rig.node.submit(env(i))
    rig.clock.t += 9.9
    rig.node.tick()
    assert rig.pcs.calls == []
    rig.clock.t += 0.1
    rig.node.tick()
    ((rsu, fid, sent),) = rig.pcs.calls
    assert rsu == 7 and len(fid) == 16 and sorted(sent) == sorted(env(i) for i in range(3))
    assert rig.state.counts() == {"waiting": 0, "in_flush": 0, "acks": 3}


def test_no_flush_when_nothing_waits(rig: Rig) -> None:
    rig.clock.t += 100
    rig.node.tick()
    assert rig.pcs.calls == []


def test_flush_at_n_flush(rig: Rig) -> None:
    for i in range(4):
        rig.node.submit(env(i))
    rig.node.tick()
    assert rig.pcs.calls == []
    rig.node.submit(env(4))
    rig.node.tick()
    assert len(rig.pcs.calls) == 1 and len(rig.pcs.calls[0][2]) == 5


def test_flush_ids_are_fresh_and_order_is_random(tmp_path: Path) -> None:
    r = Rig(tmp_path, n_flush=1000)
    orders = set()
    for round_ in range(8):
        for i in range(20):
            r.node.submit(env(round_ * 100 + i))
        r.clock.t += 10
        r.node.tick()
    ids = [fid for _, fid, _ in r.pcs.calls]
    assert len(ids) == 8 and len(set(ids)) == 8
    for _, _, sent in r.pcs.calls:
        arrival = sorted(sent, key=lambda e: next(i for i in range(800) if env(i) == e))
        orders.add(sent == arrival)
    assert orders == {False}  # never in arrival order (20! orderings; seeded, deterministic)
    r.close()


def test_envelopes_arriving_during_a_flush_wait(rig: Rig) -> None:
    rig.node.submit(env(1))
    rig.pcs.during.append(lambda: rig.node.submit(env(2)))
    rig.clock.t += 10
    rig.node.tick()
    rig.pcs.during.clear()
    assert rig.pcs.calls[0][2] == [env(1)]
    assert rig.node.fetch_unsent() == [env(2)]
    rig.clock.t += 10
    rig.node.tick()
    assert rig.pcs.calls[1][2] == [env(2)]


# --- Rule 3: flush acknowledged ---------------------------------------------------------


def test_acks_are_kept_for_ack_retention_and_envelopes_deleted(rig: Rig) -> None:
    rig.node.submit(env(1))
    rig.node.submit(env(2))
    rig.pcs.skip = {d(env(2))}  # the PCS could not ack this one
    rig.pcs.extra = [fake_ack(d(env(99))), b"short"]  # not of this flush / wrong size
    rig.clock.t += 10
    rig.node.tick()
    assert rig.state.counts() == {"waiting": 0, "in_flush": 0, "acks": 1}
    assert rig.node.fetch_unsent() == []  # both envelopes of the acknowledged flush are gone
    assert rig.node.get_ack(d(env(1))) == fake_ack(d(env(1)))
    assert rig.node.get_ack(d(env(2))) is None and rig.node.get_ack(d(env(99))) is None
    rig.clock.t += 599
    assert rig.node.get_ack(d(env(1))) is not None
    rig.clock.t += 1
    assert rig.node.get_ack(d(env(1))) is None
    rig.node.tick()
    assert rig.state.counts()["acks"] == 0


# --- Rule 4: flush not acknowledged -----------------------------------------------------


def test_flush_retry_resends_the_same_flush(rig: Rig) -> None:
    for i in range(3):
        rig.node.submit(env(i))
    rig.pcs.fail = True
    rig.clock.t += 10
    rig.node.tick()
    first_id, first = rig.pcs.calls[0][1], sorted(rig.pcs.calls[0][2])
    # Meanwhile more arrive, even past n_flush and past T: they wait for the next flush
    for i in range(10, 16):
        rig.node.submit(env(i))
    rig.clock.t += 29
    rig.node.tick()
    assert len(rig.pcs.calls) == 1
    rig.clock.t += 1
    rig.node.tick()
    assert len(rig.pcs.calls) == 2
    assert rig.pcs.calls[1][1] == first_id and sorted(rig.pcs.calls[1][2]) == first
    rig.pcs.fail = False
    rig.clock.t += 30
    rig.node.tick()
    assert rig.pcs.calls[2][1] == first_id and sorted(rig.pcs.calls[2][2]) == first
    assert all(rig.node.get_ack(d(env(i))) for i in range(3))
    rig.node.tick()  # now the waiting ones go, in a new flush
    assert rig.pcs.calls[3][1] != first_id
    assert sorted(rig.pcs.calls[3][2]) == sorted(env(i) for i in range(10, 16))
    attempts = [r["attempt"] for r in rig.trace.records if r["event"] == "flush_sent"]
    assert attempts == [1, 2, 3, 1]
    assert [r["event"] for r in rig.trace.records if r["event"].startswith("flush_")] == [
        "flush_sent", "flush_failed", "flush_sent", "flush_failed",
        "flush_sent", "flush_acked", "flush_sent", "flush_acked",
    ]  # fmt: skip


def test_restart_keeps_envelopes_flush_and_acks(rig: Rig) -> None:
    rig.node.submit(env(1))
    rig.clock.t += 10
    rig.node.tick()  # acked
    rig.node.submit(env(2))
    rig.pcs.fail = True
    rig.clock.t += 10
    rig.node.tick()  # outstanding
    fid = rig.pcs.calls[-1][1]
    rig.node.submit(env(3))  # waiting
    rig.restart()
    assert rig.node.get_ack(d(env(1))) == fake_ack(d(env(1)))
    assert sorted(rig.node.fetch_unsent()) == sorted([env(2), env(3)])
    rig.pcs.fail = False
    rig.clock.t += 30
    rig.node.tick()
    assert rig.pcs.calls[-1][1] == fid and rig.pcs.calls[-1][2] == [env(2)]


# --- Rule 5: ack collection -----------------------------------------------------------


def test_get_ack_not_yet(rig: Rig) -> None:
    rig.node.submit(env(1))
    assert rig.node.get_ack(d(env(1)), "s") is None
    rec = rig.trace.records[-1]
    assert (rec["event"], rec["found"], rec["session"]) == ("ack_request", False, "s")
    with pytest.raises(ValueError):
        rig.node.get_ack(b"short")


# --- Rule 6: fetch_unsent -------------------------------------------------------------


def test_fetch_unsent_returns_everything_held_in_random_order(rig: Rig) -> None:
    for i in range(3):
        rig.node.submit(env(i))
    rig.pcs.fail = True
    rig.clock.t += 10
    rig.node.tick()  # three in an unacknowledged flush
    for i in range(3, 30):
        rig.node.submit(env(i))
    got = rig.node.fetch_unsent()
    assert sorted(got) == sorted(env(i) for i in range(30))
    assert got != [env(i) for i in range(30)]
    rec = rig.trace.records[-1]
    assert rec["event"] == "fetch_unsent" and rec["count"] == 30
    assert rec["bytes"] == 30 * W_ENV
    # It changes nothing
    assert rig.state.counts() == {"waiting": 27, "in_flush": 3, "acks": 0}


def test_seeded_rng_needs_test_mode(tmp_path: Path) -> None:
    state = RsuState(tmp_path / "s.sqlite")
    trace = RsuTrace(None)
    with pytest.raises(ValueError):
        RsuNode(1, Config(), state, StubPcs(), trace, rng=random.Random(1))
    RsuNode(1, Config(), state, StubPcs(), trace, rng=random.SystemRandom())
    state.close()


# --- Over HTTP --------------------------------------------------------------------------


class FlushIn(BaseModel):
    rsu_id: int
    flush_id: str
    envelopes: list[str]


def stub_pcs_app(world: World, rsu_token: str, seen: list[FlushIn]) -> FastAPI:
    """Opens each envelope with the PCS key and acks it ACCEPTED with a random handle."""
    app = FastAPI()

    @app.post("/rsu/flush")
    def flush(body: FlushIn, authorization: str = Header()) -> dict[str, list[str]]:
        if authorization != f"Bearer {rsu_token}":
            raise HTTPException(401)
        seen.append(body)
        acks = []
        for b64 in body.envelopes:
            wire = base64.b64decode(b64)
            try:
                o = envelope.open_envelope(wire, world.pcs_key, world.registry.active_key)
            except (OpenFailed, AuthFailed):  # refused: a dummy ack (SPEC-QUESTION 57)
                acks.append(base64.b64encode(envelope.dummy_ack(envelope.digest(wire))).decode())
                continue
            plain = AckPlain(AckStatus.ACCEPTED, o.body.vid, o.body.seq, crypto.Rng().rid())
            acks.append(base64.b64encode(envelope.seal_ack(o.body.k_ack, o.digest, plain)).decode())
        return {"acks": acks}

    return app


def test_end_to_end_over_http(tmp_path: Path) -> None:
    world = World(tmp_path, Config(flush_interval_s=10, n_flush=1000, test_mode=True))
    rsu_token, pcs_token = crypto.new_token(), crypto.new_token()
    seen: list[FlushIn] = []
    clock = Clock()
    state = RsuState(tmp_path / "rsu.sqlite")
    trace = RsuTrace(tmp_path / "rsu.jsonl", clock=clock)
    with serving(stub_pcs_app(world, rsu_token, seen)) as pcs_url:
        link = HttpPcsLink(pcs_url, rsu_token)
        node = RsuNode(3, world.cfg, state, link, trace, clock)
        with serving(create_app(node, token_hash(pcs_token))) as rsu_url:
            radio = HttpRadio({3: rsu_url}, session_for=lambda _r: "sess-1")
            v = world.vehicle(1)
            pendings = [v.record(1000 + i, 40 + i, b"data") for i in range(3)]
            for p in pendings:
                v.send(p, 3, radio)
            # Wrong sizes over HTTP
            assert httpx.post(f"{rsu_url}/submit", content=bytes(10)).status_code == 400
            assert httpx.post(f"{rsu_url}/submit", content=bytes(W_ENV + 1)).status_code == 413
            assert httpx.get(f"{rsu_url}/ack/zz").status_code == 400
            # fetch_unsent needs the PCS's token
            assert httpx.post(f"{rsu_url}/fetch_unsent").status_code == 401
            bad = {"Authorization": f"Bearer {rsu_token}"}
            assert httpx.post(f"{rsu_url}/fetch_unsent", headers=bad).status_code == 401
            ok = {"Authorization": f"Bearer {pcs_token}"}
            r = httpx.post(f"{rsu_url}/fetch_unsent", headers=ok)
            assert sorted(base64.b64decode(e) for e in r.json()["envelopes"]) == sorted(
                c.wire for p in pendings for c in p.copies
            )
            assert v.poll_acks(radio, [3]) == []  # not yet
            clock.t += 10
            node.tick()
            assert len(seen) == 1 and seen[0].rsu_id == 3 and len(seen[0].envelopes) == 3
            acks = v.poll_acks(radio, [3])
            assert sorted(a.seq for a in acks) == [1, 2, 3]
            assert all(a.status is AckStatus.ACCEPTED for a in acks) and v.unacked() == []
            r = httpx.post(f"{rsu_url}/fetch_unsent", headers=ok)
            assert r.json()["envelopes"] == []
            # A digest the RSU never answered is a radio error at the vehicle
            with pytest.raises(RadioError):
                radio.submit(3, bytes(5))
            radio.close()
        link.close()
    trace.close()
    state.close()
    world.close()
    records = read_trace(tmp_path / "rsu.jsonl")
    assert {r["session"] for r in records if r["event"] in ("submit", "ack_request")} == {
        "sess-1",
        None,
    }


# --- Test 11: the RSU trace and the import rule ------------------------------------------


def test_rsu_constants_match_the_envelope_module() -> None:
    assert W_ENV == envelope.W_ENV and ACK_LEN == envelope.ACK_WIRE_LEN
    assert rsu_node.FLUSH_ID_LEN == 16
    for t in ("abc", crypto.new_token()):
        assert token_hash(t) == crypto.hash_token(t)


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:  # relative import inside rangesse.rsu
                base = "rangesse.rsu" + (f".{base}" if base else "")
            # "from rangesse import config" imports rangesse.config, not all of rangesse
            names.update(f"{base}.{a.name}" for a in node.names)
    return names


def test_rsu_code_imports_no_decoder_or_key_module() -> None:
    """P2 §12: the static rule. Inside rangesse, only config, serving and the rsu package
    itself may be imported; cryptography never."""
    files = sorted(RSU_ROOT.glob("*.py"))
    assert {f.name for f in files} >= {"__init__.py", "node.py", "server.py", "state.py",
                                       "trace.py"}  # fmt: skip
    allowed = ("rangesse.config", "rangesse.serving", "rangesse.rsu")
    for f in files:
        for name in _imports(f):
            if name.startswith("rangesse."):
                assert name.startswith(allowed), f"{f.name} imports {name}"
            assert not name.startswith("cryptography"), f"{f.name} imports {name}"


def test_rsu_runtime_loads_no_decoder_or_key_module() -> None:
    """The same rule at run time: importing the RSU service loads none of them."""
    code = (
        "import sys, json, rangesse.rsu.server, rangesse.rsu.node;"
        "print(json.dumps(sorted(m for m in sys.modules"
        " if m.startswith(('rangesse', 'cryptography')))))"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    loaded = json.loads(out.stdout)
    forbidden = [m for m in loaded if m.startswith("cryptography")
                 or (m.startswith("rangesse.") and not m.startswith(
                     ("rangesse.config", "rangesse.serving", "rangesse.rsu")))]  # fmt: skip
    assert forbidden == []
    assert "rangesse.rsu.server" in loaded


def _workload(tmp_path: Path) -> tuple[list[dict[str, Any]], World, list[object]]:
    """Real vehicles sending RECORDs and DELETEs through one RSU, with the stub PCS, a
    failed flush, retries, ack polls and query-time reads."""
    world = World(tmp_path, Config(flush_interval_s=10, n_flush=7, test_mode=True))
    clock = Clock(1_800_000_000.0)
    state = RsuState(tmp_path / "rsu.sqlite")
    trace = RsuTrace(tmp_path / "rsu.jsonl", clock=clock)

    class Link:
        fail = False

        def flush(self, rsu_id: int, flush_id: bytes, envs: Sequence[bytes]) -> list[bytes]:
            if self.fail:
                raise ConnectionError
            out = []
            for wire in envs:
                o = envelope.open_envelope(wire, world.pcs_key, world.registry.active_key)
                handle = hashlib.sha256(b"h" + o.body.vid + o.body.seq.to_bytes(8, "big")).digest()
                plain = AckPlain(AckStatus.ACCEPTED, o.body.vid, o.body.seq, handle[:16])
                out.append(envelope.seal_ack(o.body.k_ack, o.digest, plain))
            return out

    link = Link()
    node = RsuNode(9, world.cfg, state, link, trace, clock)

    class Radio:
        def submit(self, rsu_id: int, wire: bytes) -> bytes:
            return node.submit(wire, "radio-7f3a")

        def get_ack(self, rsu_id: int, digest: bytes) -> bytes | None:
            return node.get_ack(digest, "radio-7f3a")

    radio = Radio()
    rng = random.Random(11)
    secrets_seen: list[object] = []
    vehicles = [world.vehicle(i) for i in range(4)]
    for step in range(40):
        clock.t += 1.7
        v = vehicles[step % 4]
        if step % 9 == 8 and v.results:
            seq = next(iter(v.results))
            handle = v.handle_of(seq)
            assert handle is not None
            p = v.delete(handle, int(clock.t * 1000))
            secrets_seen.append(handle)
        else:
            ts = int(clock.t * 1000) - rng.randrange(1, 10**6)
            p = v.record(ts, rng.randrange(256), b"telemetry")
            secrets_seen.append(ts)
        c = v.send(p, 9, radio)
        secrets_seen.append(c.k_ack)
        link.fail = step in (10, 11, 12)
        node.tick()
        if step % 5 == 0:
            node.fetch_unsent()
        for veh in vehicles:
            veh.poll_acks(radio, [9])
    link.fail = False
    clock.t += 60
    node.tick()
    for veh in vehicles:
        veh.poll_acks(radio, [9])
        for seq, a in veh.results.items():
            secrets_seen.append(a.handle)
            assert seq > 0
    trace.close()
    state.close()
    secrets_seen.extend(v.vid for v in vehicles)
    return read_trace(tmp_path / "rsu.jsonl"), world, secrets_seen


def test_rsu_trace_holds_only_section_11_fields(tmp_path: Path) -> None:
    records, world, _ = _workload(tmp_path)
    world.close()
    assert records
    events = {r["event"] for r in records}
    assert events == set(EVENTS)  # the workload exercises every event
    for r in records:
        assert tuple(r) == TRACE_FIELDS
        assert isinstance(r["time"], float)
        for dg in r["digests"]:
            assert isinstance(dg, str) and len(dg) == 64
        for key in ("attempt", "count", "acks", "bytes"):
            assert r[key] is None or isinstance(r[key], int)
        if r["event"] == "submit" and r["status"] != "rejected":
            assert r["bytes"] == W_ENV


def test_rsu_trace_has_no_vid_handle_speed_or_timestamp(tmp_path: Path) -> None:
    records, world, secrets_seen = _workload(tmp_path)
    world.close()
    text = (tmp_path / "rsu.jsonl").read_text()
    for s in secrets_seen:
        if isinstance(s, bytes):
            for form in (s.hex(), base64.b64encode(s).decode()):
                assert form not in text, s
        else:
            assert isinstance(s, int)
            assert str(s) not in text
    numbers = [v for r in records for v in r.values() if isinstance(v, (int, float))]
    timestamps = {s for s in secrets_seen if isinstance(s, int)}
    assert not timestamps & {int(n) for n in numbers}
    # The vehicles' own records: nothing of any envelope's plaintext header shows
    for r in records:
        for dg in r["digests"]:
            assert dg not in {v.hex() for v in secrets_seen if isinstance(v, bytes)}


def test_orders_are_fresh_per_flush_attempt_and_per_fetch(rig: Rig) -> None:
    """Random order means a new permutation each time: not arrival order, not digest order,
    and not the same order on a retry of the same flush or on a second fetch."""
    for i in range(20):
        rig.node.submit(env(i))
    rig.pcs.fail = True
    sends = []
    for _ in range(4):
        rig.clock.t += 30
        rig.node.tick()
        sends.append(rig.pcs.calls[-1][2])
    assert len({tuple(s) for s in sends}) == 4
    assert len({rig.pcs.calls[i][1] for i in range(4)}) == 1  # one flush, retried
    fetches = [rig.node.fetch_unsent() for _ in range(4)]
    assert len({tuple(f) for f in fetches}) == 4
    for order in sends + fetches:
        assert order != sorted(order, key=d) and order != sorted(order)


def test_state_refuses_a_second_outstanding_flush(tmp_path: Path) -> None:
    state = RsuState(tmp_path / "s.sqlite")
    state.add(d(env(1)), env(1), 0.0)
    assert state.start_flush(b"\x01" * 16, 0.0) is not None
    state.add(d(env(2)), env(2), 0.0)
    assert state.start_flush(b"\x02" * 16, 0.0) is None
    out = state.outstanding()
    assert out is not None and out.flush_id == b"\x01" * 16 and len(out.envelopes) == 1
    assert state.complete_flush(b"\x02" * 16, [fake_ack(d(env(1)))], 9.0) == []  # wrong id
    assert state.counts() == {"waiting": 1, "in_flush": 1, "acks": 0}
    state.close()


def test_refused_fetch_is_traced(rig: Rig) -> None:
    rig.node.submit(env(1))
    with serving(create_app(rig.node, token_hash("pcs-token"))) as url:
        assert httpx.post(f"{url}/fetch_unsent").status_code == 401
        h = {"Authorization": "Bearer wrong"}
        assert httpx.post(f"{url}/fetch_unsent", headers=h).status_code == 401
    refused = [r for r in rig.trace.records if r["event"] == "fetch_unsent"]
    assert [(r["status"], r["count"], r["digests"]) for r in refused] == [
        ("unauthorized", None, []),
        ("unauthorized", None, []),
    ]


# --- SPEC-QUESTION 57: refusals look like acks ------------------------------------------


def _flush_view(tmp_path: Path, forged: int) -> tuple[list[dict[str, Any]], list[bytes], int]:
    """One flush of 12 envelopes, ``forged`` of them from an unregistered vehicle, through
    the stub PCS of the HTTP test. Returns the RSU's trace with the per-run random values
    masked, the acks the RSU stored, and its counts."""
    world = World(tmp_path, Config(flush_interval_s=10, n_flush=1000, test_mode=True))
    token = crypto.new_token()
    clock = Clock()
    state = RsuState(tmp_path / "rsu.sqlite")
    trace = RsuTrace(None, clock=clock)
    good, bad = world.vehicle(1), world.vehicle(2, register=False)
    with serving(stub_pcs_app(world, token, [])) as pcs_url:
        link = HttpPcsLink(pcs_url, token)
        node = RsuNode(4, world.cfg, state, link, trace, clock)
        digests = []
        for i in range(12):
            v = bad if i < forged else good
            digests.append(node.submit(v.seal_copy(v.record(1000 + i, i, b"x"), 4).wire))
        clock.t += 10
        node.tick()
        link.close()
    acks = [node.get_ack(dg) for dg in digests]
    counts = state.counts()["acks"]
    state.close()
    world.close()
    masked = [
        {k: (len(v) if k == "digests" else v) for k, v in r.items() if k != "flush_id"}
        for r in trace.records
        if r["event"] != "ack_request"
    ]
    assert all(a is not None for a in acks)
    return masked, [a for a in acks if a is not None], counts


def test_real_and_dummy_acks_are_indistinguishable_to_the_rsu(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    view_all_good, acks_good, n_good = _flush_view(tmp_path / "a", forged=0)
    view_some_bad, acks_mixed, n_mixed = _flush_view(tmp_path / "b", forged=5)
    # Same trace (counts, sizes, events), same number of stored acks, all of size 93
    assert view_all_good == view_some_bad
    assert n_good == n_mixed == 12
    assert {len(a) for a in acks_good + acks_mixed} == {ACK_LEN}
    flush_acked = [r for r in view_some_bad if r["event"] == "flush_acked"]
    assert [(r["count"], r["acks"], r["digests"]) for r in flush_acked] == [(12, 12, 12)]


def test_dummy_ack_tails_look_like_real_ones() -> None:
    """All the RSU holds is the 61-byte tail; for real acks it is nonce || AES-GCM output
    under a key the RSU lacks. Both kinds have uniform-looking bytes (chi-square over 400
    tails each; the bound has a false-alarm probability below 1e-8)."""
    dg = crypto.sha256(b"e")
    real = [
        envelope.seal_ack(crypto.Rng().randbytes(32), dg, AckPlain(AckStatus.ACCEPTED, b"v" * 8,
                                                                     1, bytes(16)))[32:]
        for _ in range(400)
    ]  # fmt: skip
    dummy = [envelope.dummy_ack(dg)[32:] for _ in range(400)]
    for tails in (real, dummy):
        assert {len(t) for t in tails} == {61} and len(set(tails)) == 400
        data = b"".join(tails)
        expected = len(data) / 256
        chi2 = sum((data.count(bytes([b])) - expected) ** 2 / expected for b in range(256))
        assert chi2 < 400


def test_dummy_ack_counts_as_no_ack_at_the_vehicle(tmp_path: Path) -> None:
    world = World(tmp_path, Config(test_mode=True))
    v = world.vehicle(1)
    p = v.record(1, 1, b"")
    c = v.seal_copy(p, 1)

    class Radio:
        def submit(self, rsu_id: int, wire: bytes) -> bytes:
            return envelope.digest(wire)

        def get_ack(self, rsu_id: int, digest: bytes) -> bytes | None:
            return envelope.dummy_ack(digest)

    assert v.poll_acks(Radio(), [1]) == []
    assert not p.done and v.unacked() == [p] and c.rsu_id == 1
    with pytest.raises(envelope.AckError):
        v.accept_ack(p, c, envelope.dummy_ack(c.digest))
    world.close()


def test_a_clock_jump_does_not_stall_the_flush_loop(rig: Rig) -> None:
    """After a jump of many T (a long pause, or a clock step), the next tick flushes at once
    and the schedule moves to the next slot in one step."""
    rig.node.submit(env(1))
    rig.clock.t += 10.0 * 10**8
    rig.node.tick()
    assert len(rig.pcs.calls) == 1
    rig.node.submit(env(2))
    rig.clock.t += 9.9
    rig.node.tick()
    assert len(rig.pcs.calls) == 1  # the next slot is a whole T away
    rig.clock.t += 0.1
    rig.node.tick()
    assert len(rig.pcs.calls) == 2


def test_rsu_reads_only_a_fetch_token_hash(tmp_path: Path) -> None:
    """SPEC-QUESTION 67: the RSU is configured with the SHA-256 hex of its fetch token, never
    the token itself; anything else in the file is refused."""
    path = tmp_path / "rsu1_fetch_token.sha256"
    token = crypto.new_token()
    path.write_text(token_hash(token) + "\n")
    assert read_token_hash(path) == crypto.hash_token(token)
    for bad in (token, token_hash(token).upper(), token_hash(token)[:-1], ""):
        path.write_text(bad)
        with pytest.raises(ValueError):
            read_token_hash(path)
