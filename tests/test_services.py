"""The services end to end over HTTP: CS server, PCS server, clients (M6).

Covers Section 12 test 6 (integrity errors on tampering) and test 7 (the CS trace holds only
the Section 10 fields and no plaintext), plus the ACL, revocation and admin endpoints.
"""

import asyncio
import base64
import os
import random
import sqlite3
import stat
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest

from rangesse.clients.do_client import DOClient
from rangesse.clients.du_client import DUClient
from rangesse.cloud.server import create_app as create_cloud_app
from rangesse.config import phase1
from rangesse.crypto import IntegrityError, hash_token, new_token
from rangesse.encoding import IndexTuple, Op, PayloadPlain, encode_payload, encode_tuple
from rangesse.pcs.core import PCS, Record, RecordRejected
from rangesse.pcs.scheduler import Scheduler
from rangesse.pcs.server import create_admin_app, create_app, load_or_create_keys
from rangesse.pcs.state import AlreadyDeleted, PCSState, UnknownRecord
from rangesse.storage.http import HttpStorage
from rangesse.storage.sqlite import SQLiteStorage
from rangesse.storage.trace import SIZE_FIELDS, TRACE_FIELDS, TracedStorage, TraceWriter, read_trace
from tests.pcs_helpers import KEYS, NOW
from tests.servers import serving


@dataclass
class Stack:
    pcs: PCS
    state: PCSState
    pcs_url: str
    admin_url: str
    cloud_db: Path
    trace: Path
    cs_token: str
    admin_token: str

    def admin_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.admin_token}"}

    def add_user(self, name: str, role: str) -> str:
        response = httpx.post(
            f"{self.admin_url}/admin/users",
            json={"name": name, "role": role},
            headers=self.admin_headers(),
        )
        response.raise_for_status()
        return str(response.json()["token"])

    def admin(self, method: str, path: str) -> Any:
        response = httpx.request(
            method, f"{self.admin_url}{path}", headers=self.admin_headers(), timeout=60
        )
        response.raise_for_status()
        return response.json()


@contextmanager
def stack(tmp_path: Path, **cfg: object) -> Iterator[Stack]:
    """A CS server and a PCS server (public and admin), talking over real HTTP."""
    cs_token, admin_token = new_token(), new_token()
    writer = TraceWriter(tmp_path / "trace.jsonl")
    backend = SQLiteStorage(tmp_path / "cloud.sqlite")
    cloud_app = create_cloud_app(TracedStorage(backend, writer), hash_token(cs_token), writer)
    with serving(cloud_app) as cs_url:
        http = HttpStorage(cs_url, cs_token)
        state = PCSState(tmp_path / "pcs.sqlite")
        config = phase1(**{"m": 16, "h": 4, "s": 2, **cfg})  # type: ignore[arg-type]
        pcs = PCS(config, KEYS, state, http, clock_ms=lambda: NOW)
        with (
            serving(create_app(pcs, state)) as pcs_url,
            serving(create_admin_app(pcs, state, hash_token(admin_token))) as admin_url,
        ):
            yield Stack(
                pcs,
                state,
                pcs_url,
                admin_url,
                tmp_path / "cloud.sqlite",
                tmp_path / "trace.jsonl",
                cs_token,
                admin_token,
            )
        http.close()
        state.close()
    writer.close()
    backend.close()


def records(count: int, seed: int = 1) -> list[Record]:
    gen = random.Random(seed)
    return [
        Record(
            f"VEH{i:05d}".encode(),
            NOW - 1000 * (i + 1),  # distinct, recent
            gen.randrange(-3, 19),  # some get clamped
            gen.randbytes(gen.randrange(0, 40)),
        )
        for i in range(count)
    ]


def keyset(rs: list[Record]) -> list[tuple[bytes, int, int, bytes]]:
    return sorted((r.vid, r.ts, r.speed, r.data) for r in rs)


def clamp(r: Record) -> Record:
    return Record(r.vid, r.ts, max(0, min(15, r.speed)), r.data)


# --- End to end ---------------------------------------------------------------


@pytest.mark.parametrize("mode", ["local", "remote"])
@pytest.mark.parametrize("rekey", [False, True])
def test_end_to_end_over_http(tmp_path: Path, mode: str, rekey: bool) -> None:
    with stack(tmp_path, i1_mode=mode, rekey_payloads=rekey, route="scoped") as s:
        do = DOClient(s.pcs_url, s.add_user("owner", "do"))
        du = DUClient(s.pcs_url, s.add_user("analyst", "du"))
        data = records(60)
        rids = do.insert_many(data[:40])
        rids.append(do.insert(data[40].vid, data[40].ts, data[40].speed, data[40].data))
        s.admin("POST", "/admin/force_batch")
        rids += do.insert_many(data[41:])
        live = {rid: clamp(r) for rid, r in zip(rids, data, strict=True)}

        def check() -> None:
            for lo, hi, t1, t2 in [
                (0, 15, None, None),
                (3, 9, None, None),
                (0, 15, NOW - 30_000, None),
            ]:
                want = [
                    r
                    for r in live.values()
                    if lo <= r.speed <= hi
                    and (t1 is None or t1 <= r.ts)
                    and (t2 is None or r.ts <= t2)
                ]
                assert keyset(du.query(lo, hi, t1, t2)) == keyset(want)

        check()
        for rid in list(live)[::7]:  # indexed and buffered records alike
            do.delete(rid)
            del live[rid]
        check()
        s.admin("POST", "/admin/force_batch")
        assert s.admin("POST", "/admin/force_consolidate")["merges"]
        check()
        stats = s.admin("GET", "/admin/stats")
        assert stats["levels"] == {"1": 1} and stats["users"] == 2
        with pytest.raises((UnknownRecord, AlreadyDeleted)):
            do.delete(rids[0])
        do.close()
        du.close()


def test_errors_map_to_the_same_exceptions(tmp_path: Path) -> None:
    with stack(tmp_path) as s:
        do = DOClient(s.pcs_url, s.add_user("owner", "do"))
        du = DUClient(s.pcs_url, s.add_user("analyst", "du"))
        with pytest.raises(RecordRejected):
            do.insert(b"VEHICLE1", 0, 5)  # ts far outside the window
        with pytest.raises(RecordRejected):
            do.insert(b"short", NOW, 5)
        with pytest.raises(UnknownRecord):
            do.delete(b"\x01" * 16)
        rid = do.insert(b"VEHICLE1", NOW, 5)
        do.delete(rid)
        with pytest.raises(UnknownRecord):  # it was only in the buffer: removed outright
            do.delete(rid)
        rid = do.insert(b"VEHICLE1", NOW, 5)
        s.admin("POST", "/admin/force_batch")
        do.delete(rid)
        with pytest.raises(AlreadyDeleted):
            do.delete(rid)
        with pytest.raises(RecordRejected):
            du.query(5, 4)
        bad = httpx.post(
            f"{s.pcs_url}/do/delete",
            json={"handle": "!!"},
            headers={"Authorization": f"Bearer {s.add_user('o2', 'do')}"},
        )
        assert bad.status_code == 400


# --- ACL, revocation and admin ------------------------------------------------


def test_every_request_is_authenticated_and_acl_checked(tmp_path: Path) -> None:
    with stack(tmp_path) as s:
        do_token, du_token = s.add_user("owner", "do"), s.add_user("analyst", "du")
        query = {"lo": 0, "hi": 15}
        record = {"vid": base64.b64encode(b"VEHICLE1").decode(), "ts": NOW, "speed": 1}
        for headers in [
            {},
            {"Authorization": "Bearer nope"},
            {"Authorization": f"Basic {du_token}"},
        ]:
            assert (
                httpx.post(f"{s.pcs_url}/du/query", json=query, headers=headers).status_code == 401
            )
            assert (
                httpx.post(f"{s.pcs_url}/do/insert", json=record, headers=headers).status_code
                == 401
            )
        as_do = {"Authorization": f"Bearer {do_token}"}
        as_du = {"Authorization": f"Bearer {du_token}"}
        assert httpx.post(f"{s.pcs_url}/du/query", json=query, headers=as_do).status_code == 403
        assert httpx.post(f"{s.pcs_url}/do/insert", json=record, headers=as_du).status_code == 403
        assert httpx.post(f"{s.pcs_url}/du/query", json=query, headers=as_du).status_code == 200
        assert httpx.get(f"{s.pcs_url}/health").status_code == 200
        # The public listener has no admin endpoints
        assert (
            httpx.post(f"{s.pcs_url}/admin/users", json={"name": "x", "role": "du"}).status_code
            == 404
        )


def test_revocation_takes_effect_on_the_next_request(tmp_path: Path) -> None:
    with stack(tmp_path) as s:
        du = DUClient(s.pcs_url, s.add_user("analyst", "du"))
        assert du.query(0, 15) == []
        s.admin("DELETE", "/admin/users/analyst")
        with pytest.raises(PermissionError):
            du.query(0, 15)
        again = DUClient(s.pcs_url, s.add_user("analyst", "du"))  # re-added: a new token
        assert again.query(0, 15) == []
        with pytest.raises(PermissionError):
            du.query(0, 15)  # the old token stays revoked
        du.close()
        again.close()


def test_tokens_are_stored_hashed(tmp_path: Path) -> None:
    with stack(tmp_path) as s:
        token = s.add_user("analyst", "du")
        rows = s.state._conn.execute("SELECT name, role, token_hash FROM users").fetchall()
        assert rows == [("analyst", "du", hash_token(token))]
        assert token.encode() not in (tmp_path / "pcs.sqlite").read_bytes()


def test_admin_users(tmp_path: Path) -> None:
    with stack(tmp_path) as s:
        s.add_user("analyst", "du")
        h = s.admin_headers()
        dup = httpx.post(
            f"{s.admin_url}/admin/users", json={"name": "analyst", "role": "du"}, headers=h
        )
        assert dup.status_code == 409
        bad = httpx.post(
            f"{s.admin_url}/admin/users", json={"name": "x", "role": "admin"}, headers=h
        )
        assert bad.status_code == 422
        assert httpx.delete(f"{s.admin_url}/admin/users/ghost", headers=h).status_code == 404


@pytest.mark.parametrize(
    ("client_host", "header", "expected"),
    [
        ("203.0.113.5", "right", [403, 403]),  # the right token, but not from loopback
        ("127.0.0.1", None, [401, 401]),  # loopback, but no token
        ("127.0.0.1", "Bearer wrong", [401, 401]),
        ("127.0.0.1", "Basic right", [401, 401]),
        ("127.0.0.1", "right", [200, 200]),  # both: allowed
    ],
)
def test_admin_needs_loopback_and_the_admin_token(
    client_host: str, header: str | None, expected: list[int]
) -> None:
    """Section 4: admin authenticates with a bearer token; section 8: and is local only."""
    pcs = PCS(phase1(m=16, h=4), KEYS, PCSState(":memory:"), SQLiteStorage(":memory:"))
    admin_token = new_token()
    app = create_admin_app(pcs, pcs._state, hash_token(admin_token))
    if header == "right":
        header = f"Bearer {admin_token}"
    elif header == "Basic right":
        header = f"Basic {admin_token}"
    headers = {} if header is None else {"Authorization": header}

    async def call() -> list[int]:
        transport = httpx.ASGITransport(app=app, client=(client_host, 40000))
        async with httpx.AsyncClient(
            transport=transport, base_url="http://pcs", headers=headers
        ) as client:
            stats = await client.get("/admin/stats")
            add = await client.post("/admin/users", json={"name": "x", "role": "du"})
            return [stats.status_code, add.status_code]

    assert asyncio.run(call()) == expected
    assert pcs.stats()["users"] == (1 if expected == [200, 200] else 0)


def test_admin_collect_garbage(tmp_path: Path) -> None:
    """Section 8: runs the step-8 deletions a running query held back."""
    with stack(tmp_path) as s:
        do = DOClient(s.pcs_url, s.add_user("owner", "do"))
        for batch in range(2):
            do.insert_many(records(4, seed=batch))
            s.admin("POST", "/admin/force_batch")
        with s.state._lock:  # a query's snapshot, held open
            snap = s.state.acquire_snapshot(0, 15, None, None, s.pcs._monotonic())
        assert s.admin("POST", "/admin/force_consolidate")["merges"]
        assert s.admin("GET", "/admin/stats")["gc_pending"] == 2  # the 2 old indexes, held back
        assert s.admin("POST", "/admin/collect_garbage") == {"collected": 0}
        s.state.release_snapshot(snap.handle)
        assert s.admin("POST", "/admin/collect_garbage") == {"collected": 2}
        assert s.admin("GET", "/admin/stats")["gc_pending"] == 0
        do.close()


def test_do_api_uses_handles(tmp_path: Path) -> None:
    """Section 8: insert returns a handle, insert_many handles, delete takes a handle."""
    with stack(tmp_path) as s:
        headers = {"Authorization": f"Bearer {s.add_user('owner', 'do')}"}
        record = {"vid": base64.b64encode(b"VEHICLE1").decode(), "ts": NOW, "speed": 3}
        one = httpx.post(f"{s.pcs_url}/do/insert", json=record, headers=headers).json()
        many = httpx.post(
            f"{s.pcs_url}/do/insert_many", json={"records": [record, record]}, headers=headers
        ).json()
        assert set(one) == {"handle"} and set(many) == {"handles"} and len(many["handles"]) == 2
        old_name = httpx.post(
            f"{s.pcs_url}/do/delete", json={"rid": one["handle"]}, headers=headers
        )
        assert old_name.status_code == 422
        ok = httpx.post(f"{s.pcs_url}/do/delete", json={"handle": one["handle"]}, headers=headers)
        assert ok.status_code == 200


# --- Test 7: the trace --------------------------------------------------------


def trace_text_of(tmp_path: Path) -> str:
    return (tmp_path / "trace.jsonl").read_text()


def hex_and_b64(value: bytes) -> list[str]:
    return [value.hex(), base64.b64encode(value).decode()]


def numbers(value: object) -> Iterator[float]:
    if isinstance(value, bool):
        return
    if isinstance(value, int | float):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from numbers(item)
    elif isinstance(value, list):
        for item in value:
            yield from numbers(item)


@pytest.mark.parametrize("mode", ["local", "remote"])
def test_trace_holds_only_section_10_fields_and_no_plaintext(tmp_path: Path, mode: str) -> None:
    """QUESTIONS #13: field whitelist; no vid, data, payload or tuple bytes in any encoding;
    no number equal to a record ts. Speeds are small numbers and cannot be searched for
    alone; no field carries them, and no plaintext tuple appears."""
    with stack(tmp_path, i1_mode=mode, rekey_payloads=True, route="scoped") as s:
        do_token, du_token = s.add_user("owner", "do"), s.add_user("analyst", "du")
        do, du = DOClient(s.pcs_url, do_token), DUClient(s.pcs_url, du_token)
        data = [
            Record(r.vid, r.ts, r.speed, r.data + b"plaintext-marker") for r in records(40, seed=7)
        ]
        handles = do.insert_many(data)
        rids = [s.state.storage_rid(h) for h in handles]
        s.admin("POST", "/admin/force_batch")
        for handle in handles[:5]:
            do.delete(handle)
        s.admin("POST", "/admin/force_batch")
        for lo, hi in [(0, 15), (3, 5), (7, 7), (12, 15)]:
            du.query(lo, hi)
            du.query(lo, hi, NOW - 20_000, NOW)
        s.admin("POST", "/admin/force_consolidate")
        du.query(0, 15)
        do.close()
        du.close()
        cs_token = s.cs_token
        # Rekeying gave the live records new storage rids: their tuples carry those now
        rekeyed = [s.state.storage_rid(h) for h in handles]
        cloud_bytes = b"".join(f.read_bytes() for f in tmp_path.glob("cloud.sqlite*"))

    # 7.1 step 2 and section 11: a handle never reaches the CS, in the trace or in storage
    assert all(rid is not None for rid in rids) and not set(handles) & set(rids)
    for handle in handles:
        assert handle not in cloud_bytes
        for form in hex_and_b64(handle):
            assert form not in trace_text_of(tmp_path)

    trace_text = (tmp_path / "trace.jsonl").read_text()
    trace = read_trace(tmp_path / "trace.jsonl")
    assert len(trace) > 20
    calls = {
        "put_payloads",
        "get_payloads",
        "delete_payloads",
        "put_dict",
        "search",
        "dump_dict",
        "delete_index",
    }
    for record in trace:
        assert tuple(record) == TRACE_FIELDS
        assert tuple(record["sizes"]) == SIZE_FIELDS
        assert isinstance(record["time"], float)
        assert record["call"] in calls
        assert record["name"] in (None, "I1", "I2")
        assert record["index_id"] is None or len(record["index_id"]) == 32
        assert record["token"] is None or len(record["token"]) == 64
        for field in ("rids", "labels", "missing"):
            assert record[field] is None or all(len(item) == 32 for item in record[field])
        assert all(isinstance(v, int) for v in record["sizes"].values())

    secrets_to_find: list[bytes] = [
        KEYS.mk_idx,
        KEYS.mk_pay,
        do_token.encode(),
        du_token.encode(),
        cs_token.encode(),
    ]
    for r in data:
        secrets_to_find += [r.vid, r.data]
        a = max(0, min(15, r.speed))
        secrets_to_find.append(encode_payload(PayloadPlain(r.vid, r.ts, a, r.data), 1024)[:32])
    for rid_list in (rids, rekeyed):
        for rid, r in zip(rid_list, data, strict=True):
            if rid is None:  # deleted and cancelled by the merge
                continue
            a = max(0, min(15, r.speed))
            for op in (Op.INS, Op.DEL):
                secrets_to_find.append(encode_tuple(IndexTuple(op, rid, a, r.ts)))
    for secret in secrets_to_find:
        for form in [*hex_and_b64(secret), secret.decode("latin-1")]:
            assert form not in trace_text
    assert "VEH0" not in trace_text and "plaintext-marker" not in trace_text

    stamps = {r.ts for r in data}
    for record in trace:
        assert not stamps & set(numbers(record))


# --- Test 6: integrity errors on tampering ------------------------------------


@pytest.mark.parametrize("mode", ["local", "remote"])
@pytest.mark.parametrize("table", ["dict_entries", "payloads"])
def test_tampering_on_the_cloud_is_an_integrity_error(
    tmp_path: Path, mode: str, table: str
) -> None:
    with stack(tmp_path, i1_mode=mode) as s:
        do, du = (
            DOClient(s.pcs_url, s.add_user("owner", "do")),
            DUClient(s.pcs_url, s.add_user("analyst", "du")),
        )
        do.insert_many(records(10))
        s.admin("POST", "/admin/force_batch")
        assert du.query(0, 15)

        column = "value" if table == "dict_entries" else "ciphertext"
        db = sqlite3.connect(s.cloud_db)
        key = "label" if table == "dict_entries" else "rid"
        for key_value, blob in db.execute(f"SELECT {key}, {column} FROM {table}").fetchall():
            flipped = bytes([blob[-1] ^ 1])
            db.execute(
                f"UPDATE {table} SET {column} = ? WHERE {key} = ?", (blob[:-1] + flipped, key_value)
            )
        db.commit()
        db.close()

        with pytest.raises(IntegrityError):
            du.query(0, 15)  # an error, never a wrong or partial result
        do.close()
        du.close()


# --- Scheduler ------------------------------------------------------------------


def test_scheduler_builds_and_merges_on_its_own() -> None:
    store = SQLiteStorage(":memory:")
    pcs = PCS(
        phase1(m=16, h=4, s=2, delta_s=0.05),
        KEYS,
        PCSState(":memory:"),
        store,
        clock_ms=lambda: NOW,
    )
    scheduler = Scheduler(pcs, 0.05)
    scheduler.start()
    try:
        for batch in range(4):
            pcs.insert_many(records(5, seed=batch))
            deadline = time.monotonic() + 10
            while pcs.stats()["open_tuples"] and time.monotonic() < deadline:
                time.sleep(0.02)
        deadline = time.monotonic() + 10
        while len(pcs._state.manifest()) > 1 and time.monotonic() < deadline:
            time.sleep(0.02)
    finally:
        scheduler.stop()
    assert [e.level for e in pcs._state.manifest()] == [2]  # four batches merged twice
    assert len(pcs.query(0, 15)) == 20
    assert scheduler.errors == 0 and scheduler.ticks > 0


def test_scheduler_keeps_going_after_a_failed_tick() -> None:
    class Flaky(SQLiteStorage):
        fail = True

        def put_payloads(self, items: Any) -> None:
            if Flaky.fail:
                Flaky.fail = False
                raise ConnectionError
            super().put_payloads(items)

    pcs = PCS(
        phase1(m=16, h=4, delta_s=0.05),
        KEYS,
        PCSState(":memory:"),
        Flaky(":memory:"),
        clock_ms=lambda: NOW,
    )
    scheduler = Scheduler(pcs, 0.05)
    pcs.insert_many(records(3))
    scheduler.start()
    deadline = time.monotonic() + 10
    while pcs.stats()["indexes"] == 0 and time.monotonic() < deadline:
        time.sleep(0.02)
    scheduler.stop()
    assert scheduler.errors == 1 and scheduler.last_error == "ConnectionError"
    assert pcs.stats()["indexes"] == 1 and len(pcs.query(0, 15)) == 3


# --- Master keys at rest ----------------------------------------------------------


def test_master_keys_are_created_sealed_and_reloaded(tmp_path: Path) -> None:
    path = tmp_path / "keys.sealed"
    keys = load_or_create_keys(path, b"pass")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert keys.mk_idx not in path.read_bytes() and keys.mk_pay not in path.read_bytes()
    assert load_or_create_keys(path, b"pass") == keys
    with pytest.raises(IntegrityError):
        load_or_create_keys(path, b"wrong")


def test_data_survives_a_pcs_restart_over_http(tmp_path: Path) -> None:
    with stack(tmp_path) as s:
        do = DOClient(s.pcs_url, s.add_user("owner", "do"))
        do.insert_many(records(8))
        s.admin("POST", "/admin/force_batch")
        do.insert_many(records(3, seed=9))  # these stay in the buffer
        do.close()
    with stack(tmp_path) as s:  # same files, new servers and PCS
        s.pcs.recover()
        du = DUClient(s.pcs_url, s.add_user("analyst2", "du"))
        assert len(du.query(0, 15)) == 11
        du.close()
