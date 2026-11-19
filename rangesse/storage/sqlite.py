"""SQLite CS backend. Wrap it in TracedStorage to get the trace."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from rangesse.storage.api import DictName, Pair, PayloadItem, follow_token

_SCHEMA = """
CREATE TABLE IF NOT EXISTS payloads (
    rid BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dict_entries (
    index_id BLOB NOT NULL,
    name TEXT NOT NULL,
    label BLOB NOT NULL,
    value BLOB NOT NULL,
    PRIMARY KEY (index_id, name, label)
) WITHOUT ROWID;
"""


class SQLiteStorage:
    def __init__(self, path: str | Path, l_lbl: int = 16) -> None:
        self._l_lbl = l_lbl
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.executescript(_SCHEMA)

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def put_payloads(self, items: Sequence[PayloadItem]) -> None:
        with self._tx() as db:
            db.executemany("INSERT OR REPLACE INTO payloads (rid, ciphertext) VALUES (?, ?)", items)

    def get_payloads(self, rids: Sequence[bytes]) -> list[tuple[bytes, bytes | None]]:
        found: list[tuple[bytes, bytes | None]] = []
        with self._lock:
            for rid in rids:
                row = self._conn.execute(
                    "SELECT ciphertext FROM payloads WHERE rid = ?", (rid,)
                ).fetchone()
                found.append((rid, None if row is None else row[0]))
        return found

    def delete_payloads(self, rids: Sequence[bytes]) -> None:
        with self._tx() as db:
            db.executemany("DELETE FROM payloads WHERE rid = ?", [(rid,) for rid in rids])

    def put_dict(self, index_id: bytes, name: DictName, entries: Sequence[Pair]) -> None:
        with self._tx() as db:
            db.executemany(
                "INSERT OR REPLACE INTO dict_entries (index_id, name, label, value) "
                "VALUES (?, ?, ?, ?)",
                [(index_id, name, lbl, value) for lbl, value in entries],
            )

    def search(self, index_id: bytes, name: DictName, token: bytes) -> list[bytes]:
        def get(lbl: bytes) -> bytes | None:
            row = self._conn.execute(
                "SELECT value FROM dict_entries WHERE index_id = ? AND name = ? AND label = ?",
                (index_id, name, lbl),
            ).fetchone()
            return None if row is None else bytes(row[0])

        with self._lock:
            return follow_token(get, token, self._l_lbl)

    def dump_dict(self, index_id: bytes, name: DictName) -> list[Pair]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT label, value FROM dict_entries WHERE index_id = ? AND name = ?",
                (index_id, name),
            ).fetchall()
        return [(row[0], row[1]) for row in rows]

    def delete_index(self, index_id: bytes) -> None:
        with self._tx() as db:
            db.execute("DELETE FROM dict_entries WHERE index_id = ?", (index_id,))
