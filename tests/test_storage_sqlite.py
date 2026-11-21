"""What only the SQLite backend has. Shared storage tests are in test_dictionary and test_trace."""

import sqlite3
import threading
from pathlib import Path

import pytest

from rangesse.config import I1Mode, phase1
from rangesse.crypto import MasterKeys
from rangesse.pcs.core import PCS, Record
from rangesse.pcs.state import PCSState
from rangesse.storage.sqlite import SQLiteStorage
from rangesse.storage.trace import TracedStorage, TraceWriter, read_trace

NOW = 1_700_000_000_000
VID = b"VEHICLE1"
INDEX_ID = b"\x33" * 16
RID = b"\x01" * 16


def test_uses_wal(tmp_path: Path) -> None:
    store = SQLiteStorage(tmp_path / "cs.sqlite")
    assert store._conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    store.close()


def test_data_survives_reopening(tmp_path: Path) -> None:
    path = tmp_path / "cs.sqlite"
    store = SQLiteStorage(path)
    store.put_payloads([(RID, b"cipher")])
    store.put_dict(INDEX_ID, "I2", [(b"l" * 16, b"v")])
    store.close()
    reopened = SQLiteStorage(path)
    assert reopened.get_payloads([RID]) == [(RID, b"cipher")]
    assert reopened.dump_dict(INDEX_ID, "I2") == [(b"l" * 16, b"v")]
    reopened.close()


def test_a_failed_upload_stores_nothing(tmp_path: Path) -> None:
    store = SQLiteStorage(tmp_path / "cs.sqlite")
    with pytest.raises(sqlite3.ProgrammingError):
        store.put_payloads([(RID, b"ok"), (b"\x02" * 16, object())])  # type: ignore[list-item]
    assert store.get_payloads([RID]) == [(RID, None)]
    store.close()


def test_concurrent_calls_from_threads(tmp_path: Path) -> None:
    store = SQLiteStorage(tmp_path / "cs.sqlite")
    errors: list[BaseException] = []

    def work(i: int) -> None:
        try:
            rid = bytes([i]) * 16
            for _ in range(20):
                store.put_payloads([(rid, b"c")])
                assert store.get_payloads([rid]) == [(rid, b"c")]
                store.put_dict(INDEX_ID, "I2", [(rid, b"v")])
                assert store.search(INDEX_ID, "I2", b"\x00" * 32) == []
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    store.close()


@pytest.mark.parametrize("mode", ["local", "remote"])
def test_pcs_runs_on_the_sqlite_backend_with_a_trace(mode: I1Mode, tmp_path: Path) -> None:
    writer = TraceWriter(tmp_path / "trace.jsonl")
    backend = SQLiteStorage(tmp_path / "cs.sqlite")
    pcs = PCS(
        phase1(m=16, h=4, i1_mode=mode),
        MasterKeys.generate(),
        PCSState(":memory:"),
        TracedStorage(backend, writer),
        clock_ms=lambda: NOW,
    )
    rids = pcs.insert_many([Record(VID, NOW, i, bytes([i])) for i in range(10)])
    pcs.build_batch()
    assert sorted(r.data for r in pcs.query(3, 5)) == [b"\x03", b"\x04", b"\x05"]
    pcs.delete(rids[4])
    pcs.build_batch()
    assert sorted(r.data for r in pcs.query(3, 5)) == [b"\x03", b"\x05"]
    backend.close()
    writer.close()
    calls = [r["call"] for r in read_trace(tmp_path / "trace.jsonl")]
    assert calls.count("put_payloads") == 1 and "get_payloads" in calls
