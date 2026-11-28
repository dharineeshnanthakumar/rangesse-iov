"""RSU state in SQLite (P2 §6, §9.2): held envelopes, the outstanding flush, stored acks.

Envelopes and acks are opaque byte strings, named by their digest. Nothing here parses them.
At most one flush is outstanding (SPEC-QUESTION 49). Every method is one transaction, so an
RSU restart loses nothing it has not been told it may delete.

Held envelopes are listed in arrival order (SPEC-QUESTION 94). The RSU shuffles every list it
sends, so the order only fixes what the shuffle starts from: arrival order, unlike the digest
order used before, does not depend on HPKE's random ephemeral keys, so a seeded test run is
reproducible.
"""

from __future__ import annotations

import hashlib
import sqlite3
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

DIGEST_LEN = 32

_SCHEMA = """
CREATE TABLE IF NOT EXISTS envelopes (
    digest BLOB PRIMARY KEY,
    body BLOB NOT NULL,
    arrived REAL NOT NULL,
    flush_id BLOB,
    arrival INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS envelopes_flush ON envelopes (flush_id);
CREATE TABLE IF NOT EXISTS flush (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    flush_id BLOB NOT NULL,
    sent_at REAL NOT NULL,
    attempts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS acks (
    digest BLOB PRIMARY KEY,
    body BLOB NOT NULL,
    expires REAL NOT NULL
) WITHOUT ROWID;
"""


def digest_of(body: bytes) -> bytes:
    """SHA-256 of an opaque envelope. hashlib, not the scheme's crypto module (P2 §12)."""
    return hashlib.sha256(body).digest()


class Outstanding(NamedTuple):
    flush_id: bytes
    sent_at: float
    attempts: int
    envelopes: list[tuple[bytes, bytes]]  # (digest, body)


class RsuState:
    def __init__(self, path: str | Path) -> None:
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.executescript(_SCHEMA)
        columns = {r[1] for r in self._conn.execute("PRAGMA table_info(envelopes)")}
        if "arrival" not in columns:  # a state file from before SPEC-QUESTION 94
            self._conn.execute(
                "ALTER TABLE envelopes ADD COLUMN arrival INTEGER NOT NULL DEFAULT 0"
            )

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

    # --- Rule 1: submit -------------------------------------------------------------

    def add(self, digest: bytes, body: bytes, now: float) -> bool:
        """Store an envelope unless its digest is already held. True if it was new."""
        with self._tx() as db:
            # Numbered after every envelope still held, so held ones keep their arrival order
            cur = db.execute(
                "INSERT OR IGNORE INTO envelopes (digest, body, arrived, flush_id, arrival) "
                "VALUES (?, ?, ?, NULL, (SELECT COALESCE(MAX(arrival), 0) + 1 FROM envelopes))",
                (digest, body, now),
            )
            return cur.rowcount > 0

    def waiting_count(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) FROM envelopes WHERE flush_id IS NULL"
            ).fetchone()
        return int(row[0])

    # --- Rules 2 to 4: flushes ------------------------------------------------------

    def outstanding(self) -> Outstanding | None:
        with self._lock:
            row = self._conn.execute("SELECT flush_id, sent_at, attempts FROM flush").fetchone()
            if row is None:
                return None
            envs = self._conn.execute(
                "SELECT digest, body FROM envelopes WHERE flush_id = ? ORDER BY arrival, digest",
                (row[0],),
            ).fetchall()
        return Outstanding(row[0], row[1], row[2], [(d, b) for d, b in envs])

    def start_flush(self, flush_id: bytes, now: float) -> Outstanding | None:
        """Assign every waiting envelope to a new flush. None if one is outstanding or
        nothing is waiting."""
        with self._tx() as db:
            if db.execute("SELECT 1 FROM flush").fetchone() is not None:
                return None
            n = db.execute(
                "UPDATE envelopes SET flush_id = ? WHERE flush_id IS NULL", (flush_id,)
            ).rowcount
            if n == 0:
                return None
            db.execute(
                "INSERT INTO flush (id, flush_id, sent_at, attempts) VALUES (1, ?, ?, 1)",
                (flush_id, now),
            )
        return self.outstanding()

    def mark_resent(self, now: float) -> None:
        with self._tx() as db:
            db.execute("UPDATE flush SET sent_at = ?, attempts = attempts + 1", (now,))

    def complete_flush(self, flush_id: bytes, acks: Sequence[bytes], expires: float) -> list[bytes]:
        """Rule 3, in one transaction: store each ack that names an envelope of this flush,
        then delete the flush's envelopes. Returns the digests of the stored acks."""
        stored: list[bytes] = []
        with self._tx() as db:
            row = db.execute("SELECT flush_id FROM flush").fetchone()
            if row is None or row[0] != flush_id:
                return stored
            members = {
                r[0]
                for r in db.execute("SELECT digest FROM envelopes WHERE flush_id = ?", (flush_id,))
            }
            for ack in acks:
                d = ack[:DIGEST_LEN]
                if d in members:
                    db.execute(
                        "INSERT OR REPLACE INTO acks (digest, body, expires) VALUES (?, ?, ?)",
                        (d, ack, expires),
                    )
                    stored.append(d)
            db.execute("DELETE FROM envelopes WHERE flush_id = ?", (flush_id,))
            db.execute("DELETE FROM flush")
        return stored

    # --- Rule 5: acks ---------------------------------------------------------------

    def ack(self, digest: bytes, now: float) -> bytes | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT body FROM acks WHERE digest = ? AND expires > ?", (digest, now)
            ).fetchone()
        return None if row is None else bytes(row[0])

    def expire_acks(self, now: float) -> int:
        with self._tx() as db:
            return db.execute("DELETE FROM acks WHERE expires <= ?", (now,)).rowcount

    # --- Rule 6: fetch_unsent -------------------------------------------------------

    def held(self) -> list[tuple[bytes, bytes]]:
        """Every held envelope, waiting or in the outstanding flush: (digest, body)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT digest, body FROM envelopes ORDER BY arrival, digest"
            ).fetchall()
        return [(d, b) for d, b in rows]

    def counts(self) -> dict[str, int]:
        with self._lock:
            q = self._conn.execute
            return {
                "waiting": int(
                    q("SELECT COUNT(*) FROM envelopes WHERE flush_id IS NULL").fetchone()[0]
                ),
                "in_flush": int(
                    q("SELECT COUNT(*) FROM envelopes WHERE flush_id IS NOT NULL").fetchone()[0]
                ),
                "acks": int(q("SELECT COUNT(*) FROM acks").fetchone()[0]),
            }
