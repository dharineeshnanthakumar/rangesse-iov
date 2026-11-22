"""Location-scoped queries (P2 §8): §13.2 test 9 (oracle, as a property test), test 10
(fetch_unsent pattern), test 15 (unreachable RSU), RSU selection, the combine rules of
SPEC-QUESTION 42 to 44, and the guarantee that a query changes no PCS state.

Each test runs in both I1 modes and both routing modes. RSUs here are in-memory buffers; the
HTTP test at the end uses real RSU servers.
"""

from __future__ import annotations

import contextlib
import time
from collections import defaultdict
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from rangesse import envelope
from rangesse.clients.du_client import DUClient
from rangesse.crypto import hash_token, new_token
from rangesse.envelope import AckError, AckStatus
from rangesse.pcs.fetch_tokens import FetchTokens
from rangesse.pcs.query import (
    FIELDS,
    HttpRsuFetcher,
    LocationQuery,
    QueryError,
    Unreachable,
    haversine_m,
)
from rangesse.pcs.server import create_app
from rangesse.rsu.node import RsuNode
from rangesse.rsu.server import HttpPcsLink, token_hash
from rangesse.rsu.server import create_app as rsu_app
from rangesse.rsu.state import RsuState
from rangesse.rsu.trace import RsuTrace
from rangesse.vehicle.client import Copy, Pending, Vehicle
from tests.p2_pcs import PCS_KEY, Net, RecordingStore
from tests.pcs_helpers import NOW
from tests.servers import serving

MODES = [(m, r) for m in ("local", "remote") for r in ("all", "scoped")]
L_MS = 40_000  # T + A


class Buffers:
    """In-memory RSU buffers, read by the PCS through fetch_unsent."""

    def __init__(self) -> None:
        self.held: dict[int, list[bytes]] = defaultdict(list)
        self.calls: list[int] = []
        self.fail: set[int] = set()
        self.slow: dict[int, float] = {}
        self.no_address: set[int] = set()

    def reachable(self, rsu: Any) -> bool:
        return rsu.rsu_id not in self.no_address

    def fetch_unsent(self, rsu_id: int) -> list[bytes]:
        self.calls.append(rsu_id)
        if rsu_id in self.fail:
            raise ConnectionError("RSU unreachable")
        if rsu_id in self.slow:
            time.sleep(self.slow[rsu_id])
        return list(self.held[rsu_id])


class World:
    """A Net, in-memory RSUs, and a LocationQuery over them."""

    def __init__(self, n_rsus: int = 4, path: str | Path = ":memory:", **cfg: Any) -> None:
        self.store = RecordingStore()
        base: dict[str, Any] = {"n_min": 1, "k_min": 1, "b_max": 100, "fetch_timeout_s": 0.5}
        self.net = Net(path, n_rsus=n_rsus, store=self.store, **{**base, **cfg})
        self.buf = Buffers()
        self.q = LocationQuery(
            self.net.pcs, self.net.state, self.net.registry, PCS_KEY, self.buf, workers=8
        )
        self.where: dict[bytes, tuple[Vehicle, Pending, Copy]] = {}  # digest -> copy
        self.processed: set[tuple[bytes, int]] = set()  # (vid, seq) flushed to the PCS

    def point(self, rsu_id: int) -> tuple[float, float]:
        e = self.net.rsus[rsu_id]
        return e.lat, e.lon

    def submit(self, v: Vehicle, p: Pending, rsu_id: int) -> Copy:
        c = v.seal_copy(p, rsu_id)
        self.buf.held[rsu_id].append(c.wire)
        self.where[c.digest] = (v, p, c)
        return c

    def flush(self, rsu_id: int) -> None:
        wires = self.buf.held.pop(rsu_id, [])
        if not wires:
            return
        for wire, ack in zip(wires, self.net.flush(rsu_id, wires), strict=True):
            if envelope.digest(wire) not in self.where:
                continue  # not an envelope a vehicle of this world sealed
            v, p, c = self.where[envelope.digest(wire)]
            with contextlib.suppress(AckError):  # a dummy ack is no ack
                v.accept_ack(p, c, ack)

    def query(self, rsu_id: int, r: float = 10.0, **kw: Any) -> list[dict[str, Any]]:
        lat, lon = self.point(rsu_id)
        args: dict[str, Any] = {"lo": 0, "hi": 15, "t1": None, "t2": None}
        args.update(kw)
        return self.q.query(args["lo"], args["hi"], args["t1"], args["t2"], lat, lon, r,
                            args.get("fields")).rows  # fmt: skip

    def close(self) -> None:
        self.q.close()
        self.net.state.close()


@pytest.fixture(params=MODES, ids=[f"{m}-{r}" for m, r in MODES])
def w(request: pytest.FixtureRequest) -> Iterator[World]:
    mode, route = request.param
    world = World(i1_mode=mode, route=route)
    yield world
    world.close()


def datas(rows: Sequence[dict[str, Any]]) -> list[bytes]:
    return sorted(r["data"] for r in rows)


def state_dump(net: Net) -> dict[str, list[tuple[Any, ...]]]:
    """Every table of the PCS database, for no-change checks."""
    with net.state.reader() as db:
        tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        return {
            t: sorted(db.execute(f"SELECT * FROM {t}").fetchall())
            for t in tables
            if t != "sqlite_sequence"
        }


# --- Selection ------------------------------------------------------------------------------


def test_haversine() -> None:
    assert haversine_m(0, 0, 0, 0) == 0
    assert haversine_m(0, 0, 0, 1) == pytest.approx(111_195, rel=1e-3)
    assert haversine_m(51.5074, -0.1278, 48.8566, 2.3522) == pytest.approx(343_550, rel=2e-3)
    assert haversine_m(-90, 0, 90, 0) == pytest.approx(20_015_115, rel=1e-3)


def test_rsu_selection_uses_r_plus_coverage(w: World) -> None:
    lat, lon = w.point(1)
    d = haversine_m(lat, lon, *w.point(2))  # about 1,112 m
    assert [e.rsu_id for e in w.q.select(lat, lon, 1)] == [1]
    assert [e.rsu_id for e in w.q.select(lat, lon, d - 300 + 1e-6)] == [1, 2]  # r + coverage
    assert [e.rsu_id for e in w.q.select(lat, lon, d - 300 - 0.01)] == [1]


def test_validation(w: World) -> None:
    lat, lon = w.point(1)
    for args in (
        (3, 2, lat, lon, 10.0),
        (0, 16, lat, lon, 10.0),
        (0, 1, lat, lon, 0.0),
        (0, 1, lat, lon, 2000.1),
        (0, 1, 91.0, lon, 10.0),
        (0, 1, lat, 181.0, 10.0),
        (0, 1, float("nan"), lon, 10.0),
    ):
        with pytest.raises(QueryError):
            w.q.query(args[0], args[1], None, None, args[2], args[3], args[4])
    with pytest.raises(QueryError):
        w.q.query(0, 1, None, None, lat, lon, 10.0, ["vid", "location"])
    assert w.buf.calls == [] and w.store.searched == []


def test_no_rsu_in_range_sends_nothing(w: World) -> None:
    v = w.net.vehicle(1)
    w.submit(v, v.record(NOW, 1, b"x"), 1)
    w.flush(1)
    w.net.pcs.build_batch()
    res = w.q.query(0, 15, None, None, 0.0, 0.0, 2000.0)
    assert res.rows == [] and res.incomplete_rsus == [] and res.as_of == NOW
    assert w.buf.calls == [] and w.store.searched == []


# --- Regions ----------------------------------------------------------------------------------


def test_only_the_regions_of_s_are_searched(w: World) -> None:
    vs = [w.net.vehicle(i) for i in range(3)]
    for rsu in (1, 2, 3):
        for v in vs:
            w.submit(v, v.record(NOW - 100_000, rsu, bytes([rsu])), rsu)
        w.flush(rsu)
    w.net.pcs.build_all(force=True)
    w.submit(vs[0], vs[0].record(NOW - 100_000, 1, b"staged"), 1)
    w.flush(1)  # staged, not yet indexed
    region_of = {e.meta.index_id: e.region_id for e in w.net.state.manifest()}
    w.store.searched.clear()
    rows = w.query(1, t2=NOW - L_MS - 1)
    assert datas(rows) == [b"\x01"] * 3 + [b"staged"]
    assert {r["rsu_id"] for r in rows} == {1}
    assert {region_of[i] for i in w.store.searched} <= {1}
    assert w.buf.calls == []  # the window ends before now - L


# --- When RSUs are read, and test 10 --------------------------------------------------------


def test_fetch_happens_exactly_when_the_window_reaches_the_present(w: World) -> None:
    lat, lon = w.point(2)
    r = haversine_m(lat, lon, *w.point(1)) - 299  # S = {1, 2, 3}
    for t2, reads in (
        (None, True),
        (NOW, True),
        (NOW - L_MS, True),
        (NOW - L_MS - 1, False),
        (NOW + 10**6, True),
    ):
        w.buf.calls.clear()
        w.q.query(0, 15, None, t2, lat, lon, r)
        assert sorted(w.buf.calls) == ([1, 2, 3] if reads else []), t2


def test_fetch_pattern_does_not_depend_on_buffer_content(w: World) -> None:
    """§13.2 test 10: the same S and window give the same calls, whatever the buffers hold."""
    lat, lon = w.point(2)
    r = haversine_m(lat, lon, *w.point(1)) - 299
    v = w.net.vehicle(1)
    patterns = []
    for fill in range(5):
        if fill == 1:
            w.submit(v, v.record(NOW, 3, b"a"), 2)
        elif fill == 2:
            w.buf.held[1].append(bytes(envelope.W_ENV))
        elif fill == 3:
            w.flush(2)
            w.flush(1)
        elif fill == 4:
            for i in range(20):
                w.submit(v, v.record(NOW, i % 16, b"b"), 3)
        w.buf.calls.clear()
        for t1 in (None, NOW - 5):
            w.q.query(0, 15, t1, None, lat, lon, r)
        patterns.append(sorted(w.buf.calls))
    assert all(p == [1, 1, 2, 2, 3, 3] for p in patterns)


# --- Unsent records and the combine rules ------------------------------------------------------


def test_unsent_records_are_returned_with_the_rsu_they_were_read_from(w: World) -> None:
    v = w.net.vehicle(1)
    w.submit(v, v.record(NOW - 1000, 7, b"in transit"), 2)
    rows = w.query(2)
    assert rows == [
        {"vid": v.vid, "ts": NOW - 1000, "speed": 7, "rsu_id": 2, "data": b"in transit"}
    ]
    assert w.query(2, lo=8) == [] and w.query(2, t1=NOW) == []  # filters apply
    assert w.query(2, t2=NOW - L_MS - 1) == []  # window not reaching the present


def test_bad_unsent_envelopes_are_ignored_and_nothing_changes(w: World) -> None:
    good, stranger, revoked = w.net.vehicle(1), w.net.vehicle(2, register=False), w.net.vehicle(3)
    w.net.registry.revoke_vehicle(revoked.vid)
    w.submit(good, good.record(NOW, 1, b"good"), 1)
    w.submit(stranger, stranger.record(NOW, 1, b"stranger"), 1)
    w.submit(revoked, revoked.record(NOW, 1, b"revoked"), 1)
    c = good.seal_copy(good.record(NOW, 1, b"mismatch"), 2)
    w.buf.held[1].append(c.wire)  # names RSU 2, read from RSU 1
    w.submit(good, good.record(NOW - w.net.cfg.t_late_ms - 1, 1, b"too old"), 1)
    w.buf.held[1].append(bytes(envelope.W_ENV))
    w.buf.held[1].append(b"short")
    before = state_dump(w.net)
    assert datas(w.query(1)) == [b"good"]
    assert state_dump(w.net) == before  # no alarm, no refusal, no chain entry: nothing
    assert w.net.alarms() == []


def test_unsent_copy_of_an_ingested_record_is_dropped(w: World) -> None:
    """7.1 (#43): the record's RSU is the one whose copy was ingested."""
    v = w.net.vehicle(1)
    p = v.record(NOW, 5, b"resent")
    w.submit(v, p, 1)  # stays at RSU 1
    w.submit(v, p, 3)
    w.flush(3)  # ingested through RSU 3
    assert w.query(1) == []  # S = {1}: the RSU 1 copy is not shown
    lat, lon = w.point(2)
    r = haversine_m(lat, lon, *w.point(1)) - 299  # S = {1, 2, 3}
    res = w.q.query(0, 15, None, None, lat, lon, r)
    assert [(x["data"], x["rsu_id"]) for x in res.rows] == [(b"resent", 3)]


def test_unsent_copy_of_a_deleted_record_does_not_come_back(w: World) -> None:
    v = w.net.vehicle(1)
    p = v.record(NOW, 5, b"gone")
    w.submit(v, p, 1)
    w.submit(v, p, 2)
    w.flush(2)
    handle = v.handle_of(p.seq)
    assert handle is not None
    w.submit(v, v.delete(handle, NOW), 2)
    w.flush(2)
    assert w.query(1) == [] and w.query(2) == []


def test_unsent_delete_hides_the_record(w: World) -> None:
    """7.3: an unsent DELETE whose handle belongs to the same vid removes that record."""
    a, b = w.net.vehicle(1), w.net.vehicle(2)
    pa = a.record(NOW, 5, b"a")
    w.submit(a, pa, 1)
    w.flush(1)
    w.net.pcs.build_batch()
    ha = a.handle_of(pa.seq)
    assert ha is not None
    w.submit(a, a.delete(ha, NOW), 1)  # not flushed yet
    w.submit(b, b.delete(ha, NOW), 1)  # another vehicle naming a's handle: no effect
    assert w.query(1) == []  # reaches the present: a's delete applies
    # Only b's forged delete in transit: the record shows
    w.buf.held[1] = [x for x in w.buf.held[1] if w.where[envelope.digest(x)][0] is b]
    assert datas(w.query(1)) == [b"a"]


def test_delete_in_transit_matters_only_when_the_window_reaches_the_present(w: World) -> None:
    a = w.net.vehicle(1)
    pa = a.record(NOW - 100_000, 5, b"old")
    w.submit(a, pa, 1)
    w.flush(1)
    ha = a.handle_of(pa.seq)
    assert ha is not None
    w.submit(a, a.delete(ha, NOW), 1)
    assert w.query(1) == []
    assert datas(w.query(1, t2=NOW - L_MS - 1)) == [b"old"]  # RSUs not read


def test_unsent_copies_are_deduplicated(w: World) -> None:
    v = w.net.vehicle(1)
    p = v.record(NOW, 5, b"twice")
    w.submit(v, p, 2)
    w.submit(v, p, 1)
    w.submit(v, p, 2)
    lat, lon = w.point(1)
    r = haversine_m(lat, lon, *w.point(2)) - 299
    res = w.q.query(0, 15, None, None, lat, lon, r)
    assert [(x["data"], x["rsu_id"]) for x in res.rows] == [(b"twice", 1)]  # lowest rsu_id


def test_fields_projection(w: World) -> None:
    v = w.net.vehicle(1)
    w.submit(v, v.record(NOW, 4, b"x"), 1)
    w.flush(1)
    w.submit(v, v.record(NOW, 4, b"y"), 1)
    rows = w.query(1, fields=["speed", "rsu_id"])
    assert rows == [{"speed": 4, "rsu_id": 1}, {"speed": 4, "rsu_id": 1}]
    assert w.query(1, fields=[]) == [{}, {}]
    assert set(w.query(1)[0]) == set(FIELDS)


# --- Test 15: an unreachable RSU ---------------------------------------------------------------


def test_unreachable_and_slow_rsus_are_listed_and_the_rest_returned(w: World) -> None:
    vs = [w.net.vehicle(i) for i in range(3)]
    for rsu in (1, 2, 3):
        w.submit(vs[rsu - 1], vs[rsu - 1].record(NOW, 1, bytes([rsu])), rsu)  # unsent
    w.submit(vs[0], vs[0].record(NOW, 2, b"staged at 1"), 1)
    w.flush(1)
    w.submit(vs[0], vs[0].record(NOW, 3, b"unsent at 1"), 1)
    w.buf.fail = {2}
    w.buf.slow = {3: 2.0}  # longer than fetch_timeout (0.5 s)
    lat, lon = w.point(2)
    r = haversine_m(lat, lon, *w.point(1)) - 299
    start = time.monotonic()
    res = w.q.query(0, 15, None, None, lat, lon, r)
    assert time.monotonic() - start < 1.5
    assert res.incomplete_rsus == [2, 3]
    assert datas(res.rows) == [b"\x01", b"staged at 1", b"unsent at 1"]


# --- Test 9: the oracle ---------------------------------------------------------------------------

Op = tuple[str, int, int, int]
_record = st.tuples(st.just("record"), st.integers(0, 3), st.integers(1, 4), st.integers(0, 120))
_flush = st.tuples(st.just("flush"), st.integers(1, 4), st.just(0), st.just(0))
op = st.one_of(
    _record,
    _record,
    _flush,
    st.tuples(st.just("resend"), st.integers(0, 3), st.integers(1, 4), st.just(0)),
    st.tuples(st.just("flush"), st.integers(1, 4), st.just(0), st.just(0)),
    st.tuples(st.just("delete"), st.integers(0, 3), st.integers(1, 4), st.just(0)),
    st.tuples(st.just("delete"), st.integers(0, 3), st.integers(1, 4), st.just(0)),
    st.tuples(st.just("build"), st.just(0), st.just(0), st.just(0)),
    st.tuples(st.just("build"), st.just(0), st.just(0), st.just(0)),
    st.tuples(st.just("merge"), st.just(0), st.just(0), st.just(0)),
    st.tuples(st.just("query"), st.integers(1, 4), st.integers(0, 3), st.integers(0, 4)),
)
RADII = [5.0, 900.0, 2000.0, 1500.0]
T2 = [None, NOW, NOW - L_MS, NOW - L_MS - 1, NOW - 60_000]


def oracle(
    w: World, truth: dict[tuple[bytes, int], dict[str, Any]], q: tuple[int, ...]
) -> list[tuple[bytes, int]]:
    rsu, ri, ti, lo = q
    lat, lon = w.point(rsu)
    r, t2 = RADII[ri], T2[ti]
    s = {e.rsu_id for e in w.q.select(lat, lon, r)}
    reach = t2 is None or t2 >= NOW - L_MS
    held: dict[tuple[bytes, int], set[int]] = defaultdict(set)  # records in transit
    pending_deletes: set[bytes] = set()  # handles with an unsent DELETE in S
    for rid, wires in w.buf.held.items():
        for wire in wires:
            v, p, _ = w.where[envelope.digest(wire)]
            if p.env_type == envelope.EnvType.RECORD:
                held[(v.vid, p.seq)].add(rid)
            elif rid in s and (v.vid, p.seq) not in w.processed:
                pending_deletes.add(p.data)
    rows = []
    for key, rec in truth.items():
        if not (lo <= rec["speed"] <= 15 and (t2 is None or rec["ts"] <= t2)):
            continue
        if rec["ingested"] is not None:
            if rec["deleted"] or rec["ingested"] not in s:
                continue
            if reach and rec["handle"] in pending_deletes:
                continue
            rows.append((rec["data"], rec["ingested"]))
        elif reach and held[key] & s:
            rows.append((rec["data"], min(held[key] & s)))
    return sorted(rows)


def check(w: World, truth: dict[tuple[bytes, int], dict[str, Any]], q: tuple[int, ...]) -> None:
    rsu, ri, ti, lo = q
    lat, lon = w.point(rsu)
    res = w.q.query(lo, 15, None, T2[ti], lat, lon, RADII[ri])
    assert sorted((x["data"], x["rsu_id"]) for x in res.rows) == oracle(w, truth, q)
    assert res.incomplete_rsus == []


@settings(max_examples=30, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(ops=st.lists(op, min_size=20, max_size=70), mode=st.sampled_from(MODES))
def test_query_equals_the_oracle(ops: Sequence[Op], mode: tuple[str, str]) -> None:
    w = World(i1_mode=mode[0], route=mode[1], n_min=2, k_min=1, b_max=4, s=2)
    vs = [w.net.vehicle(i) for i in range(4)]
    truth: dict[tuple[bytes, int], dict[str, Any]] = {}
    sent: dict[tuple[bytes, int], tuple[Pending, int]] = {}  # last copy's RSU
    counter = 0
    try:
        for kind, a, b, c in ops:
            if kind == "record":
                v, counter = vs[a], counter + 1
                p = v.record(NOW - c * 1000, counter % 16, counter.to_bytes(2, "big"))
                w.submit(v, p, b)
                truth[(v.vid, p.seq)] = {
                    "data": p.data, "speed": p.speed, "ts": p.ts,
                    "ingested": None, "deleted": False, "handle": None,
                }  # fmt: skip
                sent[(v.vid, p.seq)] = (p, b)
            elif kind == "resend":
                cands = [(k, x) for k, x in sent.items() if k[0] == vs[a].vid]
                if cands:
                    (_, (p, _)) = cands[-1]
                    w.submit(vs[a], p, b)
            elif kind == "flush":
                wires = list(w.buf.held.get(a, []))
                w.flush(a)
                for wire in wires:
                    v, p, _ = w.where[envelope.digest(wire)]
                    w.processed.add((v.vid, p.seq))
                    ack = v.results.get(p.seq)
                    if ack is None:
                        continue
                    if p.env_type == envelope.EnvType.RECORD and ack.status is AckStatus.ACCEPTED:
                        rec = truth[(v.vid, p.seq)]
                        if rec["ingested"] is None:
                            rec["ingested"], rec["handle"] = a, ack.handle
                    elif ack.status is AckStatus.DELETED:
                        for rec in truth.values():
                            if rec["handle"] == ack.handle:
                                rec["deleted"] = True
            elif kind == "delete":
                v = vs[a]
                live = [
                    (k, rec) for k, rec in truth.items()
                    if k[0] == v.vid and rec["handle"] is not None and not rec["deleted"]
                ]  # fmt: skip
                if live:
                    w.submit(v, v.delete(live[0][1]["handle"], NOW), b)
            elif kind == "build":
                w.net.pcs.build_all(force=True)
            elif kind == "merge":
                w.net.pcs.consolidate()
            elif kind == "query":
                check(w, truth, (a, b, b % len(T2), c))
        # Finally every RSU, radius and window
        for rsu in (1, 2, 3, 4):
            for ri in range(len(RADII)):
                for ti in range(len(T2)):
                    check(w, truth, (rsu, ri, ti, 0))
    finally:
        w.close()


# --- Over HTTP, with real RSUs -------------------------------------------------------------------


class LateLink:
    """A PCS link whose RSU token is set once the RSU is registered (its address is known
    only after its server starts)."""

    def __init__(self, pcs_url: str) -> None:
        self.pcs_url = pcs_url
        self.link: HttpPcsLink | None = None

    def flush(self, rsu_id: int, flush_id: bytes, envelopes: Sequence[bytes]) -> list[bytes]:
        assert self.link is not None
        return self.link.flush(rsu_id, flush_id, envelopes)


def test_location_query_over_http(tmp_path: Path) -> None:
    net = Net(tmp_path / "pcs.sqlite", n_rsus=0, n_min=1, k_min=1)
    fetch_tokens = FetchTokens()
    du_token = new_token()
    net.state.add_user("analyst", "du", hash_token(du_token))
    h = {"Authorization": f"Bearer {du_token}"}
    v = net.vehicle(1)
    with serving(create_app(net.pcs, net.state, net.ingest)) as pcs_plain:
        links = {i: LateLink(pcs_plain) for i in (1, 2, 3)}
        nodes = {
            i: RsuNode(i, net.cfg, RsuState(tmp_path / f"rsu{i}.sqlite"), links[i], RsuTrace(None))
            for i in (1, 2, 3)
        }
        # SPEC-QUESTION 62, 67: register_rsu records each RSU's address and issues its own
        # fetch token; the RSU is given only that token's hash
        issued = {
            i: net.registry.register_rsu(i, 12.9 + i / 100 if i < 3 else 13.5, 77.5, 300.0, i)
            for i in (1, 2, 3)  # RSU 3 is far away, and gets no address
        }
        for i, tokens in issued.items():
            links[i].link = HttpPcsLink(pcs_plain, tokens.flush)
            fetch_tokens.set(i, tokens.fetch)
        with (
            serving(rsu_app(nodes[1], token_hash(issued[1].fetch))) as u1,
            serving(rsu_app(nodes[2], token_hash(issued[2].fetch))) as u2,
        ):
            with net.state.transaction() as db:
                for i, url in ((1, u1), (2, u2)):
                    db.execute("UPDATE rsus SET url = ? WHERE rsu_id = ?", (url, i))
            assert net.registry.rsu(1).url == u1  # type: ignore[union-attr]
            # Each RSU accepts only its own fetch token: RSU 1's is refused by RSU 2
            for url, token, ok in (
                (u1, issued[1].fetch, True),
                (u2, issued[2].fetch, True),
                (u2, issued[1].fetch, False),
                (u1, issued[2].fetch, False),
                (u1, issued[1].flush, False),
            ):
                r = httpx.post(f"{url}/fetch_unsent", headers={"Authorization": f"Bearer {token}"})
                assert r.status_code == (200 if ok else 401)
            fetcher = HttpRsuFetcher(net.registry, fetch_tokens)
            q = LocationQuery(net.pcs, net.state, net.registry, PCS_KEY, fetcher)
            with serving(create_app(net.pcs, net.state, net.ingest, q)) as pcs_url:
                nodes[1].submit(v.seal_copy(v.record(NOW, 3, b"flushed"), 1).wire)
                nodes[1]._next_due = 0.0
                nodes[1].tick()
                nodes[2].submit(v.seal_copy(v.record(NOW, 3, b"waiting"), 2).wire)
                du = DUClient(pcs_url, du_token)
                lat, lon = 12.9 + 2 / 100, 77.5
                res = du.query_location(0, 15, lat, lon, 1500.0)
                assert sorted((r["data"], r["rsu_id"]) for r in res.rows) == [
                    (b"flushed", 1),
                    (b"waiting", 2),
                ]
                assert res.incomplete_rsus == [] and res.as_of == NOW
                assert du.query_location(0, 15, lat, lon, 1.0).rows[0]["data"] == b"waiting"
                with pytest.raises(QueryError):
                    du.query_location(0, 15, lat, lon, 5000.0)
                # An RSU in range without an address: 501, whatever the window
                near3 = {"lo": 0, "hi": 15, "lat": 13.5, "lon": 77.5, "r": 10.0}
                for t2 in (None, NOW - 10**6):
                    r = httpx.post(f"{pcs_url}/du/query", json={**near3, "t2": t2}, headers=h)
                    assert r.status_code == 501
                # No location: the Phase 1 query is refused without direct_ingest
                r = httpx.post(f"{pcs_url}/du/query", json={"lo": 0, "hi": 15}, headers=h)
                assert r.status_code == 400
                part = {"lo": 0, "hi": 15, "lat": lat}
                assert httpx.post(f"{pcs_url}/du/query", json=part, headers=h).status_code == 400
                du.close()
            with serving(create_app(net.pcs, net.state, net.ingest)) as no_loc:
                body = {"lo": 0, "hi": 15, "lat": lat, "lon": lon, "r": 10.0}
                assert httpx.post(f"{no_loc}/du/query", json=body, headers=h).status_code == 501
            q.close()
            fetcher.close()
        for link in links.values():
            if link.link is not None:
                link.link.close()
    net.state.close()


def test_an_rsu_without_an_address_makes_the_query_unanswerable(w: World) -> None:
    w.buf.no_address = {2}
    lat, lon = w.point(1)
    r = haversine_m(lat, lon, *w.point(2)) - 299
    with pytest.raises(Unreachable):
        w.q.query(0, 15, None, None, lat, lon, r)
    with pytest.raises(Unreachable):
        w.q.query(0, 15, None, NOW - 10**6, lat, lon, r)  # not even when nothing is read
    assert w.buf.calls == []
    assert w.query(1) == []  # S = {1}: fine


def test_a_flush_landing_during_the_query_is_not_lost(w: World) -> None:
    """#42: the RSUs are read before the snapshot. Here each RSU flushes at the moment it is
    read, so it returns nothing; the snapshot taken afterwards must hold the record."""
    v = w.net.vehicle(1)
    w.submit(v, v.record(NOW, 5, b"in flight"), 1)
    real_fetch = w.buf.fetch_unsent

    def flush_then_read(rsu_id: int) -> list[bytes]:
        w.flush(rsu_id)
        return real_fetch(rsu_id)

    w.buf.fetch_unsent = flush_then_read  # type: ignore[method-assign]
    rows = w.query(1)
    assert [(r["data"], r["rsu_id"]) for r in rows] == [(b"in flight", 1)]


def test_a_rejected_delete_left_at_another_rsu_does_not_hide_the_record(w: World) -> None:
    """7.1 applies to DELETEs too: a DELETE the PCS processed (here REJECTED for a chain
    break) is dropped, so its copy still held by another RSU removes nothing."""
    v = w.net.vehicle(1)
    p = v.record(NOW, 5, b"kept")
    w.submit(v, p, 1)
    w.flush(1)
    handle = v.handle_of(p.seq)
    assert handle is not None
    v._last_hash = b"\x07" * 32  # a broken chain: the delete will be REJECTED
    d = v.delete(handle, NOW)
    w.submit(v, d, 1)
    w.submit(v, d, 2)
    w.flush(2)
    assert v.results[d.seq].status is AckStatus.REJECTED
    assert datas(w.query(1)) == [b"kept"]


def test_unsent_speed_is_clamped(w: World) -> None:
    v = w.net.vehicle(1)
    w.submit(v, v.record(NOW, 300, b"fast"), 1)
    rows = w.query(1, lo=15)
    assert [(r["data"], r["speed"]) for r in rows] == [(b"fast", 15)]


def test_an_rsu_without_a_fetch_token_cannot_be_read(tmp_path: Path) -> None:
    """SPEC-QUESTION 67: an RSU with an address but no fetch token is treated like one with
    no address (#62): the fetcher will not read it, so a query reaching it answers 501."""
    net = Net(tmp_path / "pcs.sqlite", n_rsus=0)
    net.registry.register_rsu(1, 12.9, 77.5, 300.0, 1, "http://127.0.0.1:9")
    net.registry.register_rsu(2, 12.9, 77.6, 300.0, 2, "http://127.0.0.1:9")
    tokens = FetchTokens(tokens={2: "t2"})
    fetcher = HttpRsuFetcher(net.registry, tokens)
    one, two = net.registry.rsu(1), net.registry.rsu(2)
    assert one is not None and two is not None
    assert not fetcher.reachable(one) and fetcher.reachable(two)
    with pytest.raises(Unreachable):
        fetcher.fetch_unsent(1)
    q = LocationQuery(net.pcs, net.state, net.registry, PCS_KEY, fetcher)
    with pytest.raises(Unreachable):
        q.query(0, 15, None, None, 12.9, 77.5, 10.0)
    q.close()
    fetcher.close()
    net.state.close()
