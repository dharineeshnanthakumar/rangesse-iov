"""PCS state in SQLite: manifest, record directory, buffers and recovery logs (SPEC Section 2).

Every method is one atomic transaction under one lock, so a query's snapshot of the manifest
and both buffers is consistent (SPEC-QUESTION 17).

Besides the Section 2 state, three logs make builds and merges crash-safe:
- pending_index: every index_id is logged before its upload, so an orphan on the CS can
  always be found and deleted (the storage API has no call that lists indexes);
- merge_job and merge_rekey: the merge in progress, and each rekeyed payload's new rid and
  ciphertext, persisted before upload (SPEC-QUESTION 5);
- gc_queue: old indexes and payloads to delete once no snapshot needs them (SPEC-QUESTION 7).

The directory is keyed by the rid the DO was given at insert (its handle, which never changes)
and stores the record's current storage rid as a field, which rekeying changes. So delete by
rid keeps working after a rekey (SPEC-QUESTION 25). Everything else looks records up by
their storage rid.
"""

from __future__ import annotations

import sqlite3
import struct
import threading
from collections.abc import Collection, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import NamedTuple

from rangesse.encoding import INDEX_ID_LEN, Op
from rangesse.index import IndexMeta

_SCHEMA = """
CREATE TABLE IF NOT EXISTS manifest (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    index_id BLOB NOT NULL UNIQUE,
    level INTEGER NOT NULL,
    tier TEXT NOT NULL,
    n INTEGER NOT NULL,
    m2 INTEGER NOT NULL,
    min_ts INTEGER NOT NULL,
    max_ts INTEGER NOT NULL,
    c BLOB
);
CREATE TABLE IF NOT EXISTS directory (
    handle BLOB PRIMARY KEY,
    rid BLOB NOT NULL UNIQUE,
    a INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    state TEXT NOT NULL,
    location TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS directory_location ON directory (location);
CREATE TABLE IF NOT EXISTS buffer (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    slot TEXT NOT NULL,
    op INTEGER NOT NULL,
    rid BLOB NOT NULL,
    a INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    payload BLOB,
    ciphertext BLOB
);
CREATE TABLE IF NOT EXISTS counters (
    name TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_index (
    index_id BLOB PRIMARY KEY,
    kind TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS merge_job (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    level INTEGER NOT NULL,
    old_ids BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS merge_rekey (
    old_rid BLOB PRIMARY KEY,
    new_rid BLOB NOT NULL UNIQUE,
    ciphertext BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS users (
    name TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS vehicles (
    vid BLOB PRIMARY KEY,
    public_key BLOB NOT NULL,
    status TEXT NOT NULL,
    registered_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS rsus (
    rsu_id INTEGER PRIMARY KEY,
    lat REAL NOT NULL,
    lon REAL NOT NULL,
    coverage_m REAL NOT NULL,
    region_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS gc_queue (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    item BLOB NOT NULL,
    retire_epoch INTEGER NOT NULL
);
"""

OPEN = "open"
CLOSING = "closing"
ROLE_DO = "do"
ROLE_DU = "du"
GC_INDEX = "index"
GC_PAYLOAD = "payload"


class RecordState(Enum):
    LIVE = "LIVE"
    DELETE_PENDING = "DELETE_PENDING"


class UnknownRecord(Exception):
    """Delete of a rid that is not in the directory."""


class AlreadyDeleted(Exception):
    """Delete of a rid that is already DELETE_PENDING."""


class DirEntry(NamedTuple):
    a: int
    ts: int
    state: RecordState
    location: str  # "open", "closing" or the index_id in hex (SPEC-QUESTION 8)


class BufferRow(NamedTuple):
    seq: int
    op: Op
    rid: bytes
    a: int
    ts: int
    payload: bytes | None  # plaintext P bytes; a tombstone has none
    ciphertext: bytes | None  # set once, before upload (SPEC-QUESTION 5)


class NewRecord(NamedTuple):
    handle: bytes  # given to the DO; never sent to the CS
    rid: bytes  # storage rid, drawn independently (7.1 step 2)
    a: int
    ts: int
    payload: bytes


class GCItem(NamedTuple):
    seq: int
    kind: str  # GC_INDEX or GC_PAYLOAD
    item: bytes  # index_id or rid


@dataclass(frozen=True)
class ManifestEntry:
    meta: IndexMeta
    level: int
    tier: str


@dataclass(frozen=True)
class Snapshot:
    manifest: tuple[ManifestEntry, ...]
    buffer: tuple[BufferRow, ...]  # open and closing rows that pass the query's filters
    epoch: int  # manifest version this snapshot saw
    handle: int  # for release_snapshot
    started: float  # monotonic seconds


def _encode_c(c: tuple[int, ...] | None) -> bytes | None:
    return None if c is None else struct.pack(f">{len(c)}I", *c)


def _decode_c(blob: bytes | None) -> tuple[int, ...] | None:
    return None if blob is None else struct.unpack(f">{len(blob) // 4}I", blob)


_ROW_COLUMNS = "seq, op, rid, a, ts, payload, ciphertext"
_MANIFEST_COLUMNS = "index_id, n, m2, min_ts, max_ts, c, level, tier"


def _row(values: Sequence[object]) -> BufferRow:
    seq, op, rid, a, ts, payload, ciphertext = values
    return BufferRow(seq, Op(op), rid, a, ts, payload, ciphertext)  # type: ignore[arg-type]


def _manifest_entry(r: Sequence[object]) -> ManifestEntry:
    index_id, n, m2, min_ts, max_ts, c, level, tier = r
    meta = IndexMeta(index_id, n, m2, min_ts, max_ts, _decode_c(c))  # type: ignore[arg-type]
    return ManifestEntry(meta, level, tier)  # type: ignore[arg-type]


class PCSState:
    def __init__(self, path: str | Path) -> None:
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        # In WAL mode, FULL syncs on every commit: an acknowledged record is durable (7.1)
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.executescript(_SCHEMA)
        self._epoch = self._count(
            "SELECT COALESCE(MAX(value), 0) FROM counters WHERE name = 'epoch'", ()
        )
        # Snapshots in use: handle -> (epoch, started). In memory: none survive a restart
        self._active: dict[int, tuple[int, float]] = {}
        self._next_handle = 0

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

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """One atomic write transaction, for the Phase 2 modules (registry, ingest) that
        keep their own tables in this database."""
        with self._tx() as db:
            yield db

    @contextmanager
    def reader(self) -> Iterator[sqlite3.Connection]:
        """The connection under the state lock, for reads."""
        with self._lock:
            yield self._conn

    def _bump_epoch(self, db: sqlite3.Connection) -> int:
        """A new manifest version, inside the caller's transaction."""
        epoch = self._epoch + 1
        db.execute(
            "INSERT INTO counters (name, value) VALUES ('epoch', ?) "
            "ON CONFLICT (name) DO UPDATE SET value = excluded.value",
            (epoch,),
        )
        return epoch

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # --- Insert and delete (7.1, 7.2) -------------------------------------------------

    def add_records(self, records: Sequence[NewRecord], clamped: int) -> None:
        with self._tx() as db:
            db.executemany(
                "INSERT INTO buffer (slot, op, rid, a, ts, payload) VALUES (?, ?, ?, ?, ?, ?)",
                [(OPEN, int(Op.INS), r.rid, r.a, r.ts, r.payload) for r in records],
            )
            db.executemany(
                "INSERT INTO directory (handle, rid, a, ts, state, location) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [(r.handle, r.rid, r.a, r.ts, RecordState.LIVE.value, OPEN) for r in records],
            )
            if clamped:
                db.execute(
                    "INSERT INTO counters (name, value) VALUES ('clamped', ?) "
                    "ON CONFLICT (name) DO UPDATE SET value = value + excluded.value",
                    (clamped,),
                )

    def delete_record(self, handle: bytes) -> str:
        """Apply 7.2 steps 1 to 3 atomically. Returns the location the record was in.

        handle is the rid the DO was given; the tombstone carries the current storage rid.
        """
        with self._tx() as db:
            row = db.execute(
                "SELECT rid, a, ts, state, location FROM directory WHERE handle = ?", (handle,)
            ).fetchone()
            if row is None:
                raise UnknownRecord
            rid, a, ts, state, location = row
            if state == RecordState.DELETE_PENDING.value:
                raise AlreadyDeleted
            if location == OPEN:
                db.execute("DELETE FROM buffer WHERE rid = ? AND slot = ?", (rid, OPEN))
                db.execute("DELETE FROM directory WHERE rid = ?", (rid,))
                return str(location)
            # SPEC-QUESTION: 8  a record in the closing buffer gets a tombstone, as if indexed
            db.execute(
                "INSERT INTO buffer (slot, op, rid, a, ts) VALUES (?, ?, ?, ?, ?)",
                (OPEN, int(Op.DEL), rid, a, ts),
            )
            db.execute(
                "UPDATE directory SET state = ? WHERE rid = ?",
                (RecordState.DELETE_PENDING.value, rid),
            )
            return str(location)

    def storage_rid(self, handle: bytes) -> bytes | None:
        """The current storage rid of the record the DO knows by handle."""
        with self._lock:
            row = self._conn.execute(
                "SELECT rid FROM directory WHERE handle = ?", (handle,)
            ).fetchone()
        return None if row is None else bytes(row[0])

    def directory_snapshot(self) -> dict[bytes, tuple[bytes, int, int, RecordState]]:
        """handle -> (storage rid, a, ts, state), for every record. For evaluation only: the
        ground truth of the trace export (rangesse.eval.trace_export)."""
        with self._lock:
            rows = self._conn.execute("SELECT handle, rid, a, ts, state FROM directory").fetchall()
        return {r[0]: (r[1], r[2], r[3], RecordState(r[4])) for r in rows}

    def directory_get(self, rid: bytes) -> DirEntry | None:
        return self.directory_entries([rid]).get(rid)

    def directory_entries(self, rids: Collection[bytes]) -> dict[bytes, DirEntry]:
        found: dict[bytes, DirEntry] = {}
        with self._lock:
            for rid in rids:
                row = self._conn.execute(
                    "SELECT a, ts, state, location FROM directory WHERE rid = ?", (rid,)
                ).fetchone()
                if row is not None:
                    found[rid] = DirEntry(row[0], row[1], RecordState(row[2]), row[3])
        return found

    # --- Build batch (7.3) ------------------------------------------------------------

    def close_batch(self, b_max: int) -> list[BufferRow]:
        """Swap: the oldest b_max open rows become the closing buffer (7.3 step 1).

        An existing closing buffer, left by a failed build, is returned instead.
        """
        with self._tx() as db:
            query = f"SELECT {_ROW_COLUMNS} FROM buffer WHERE slot = ? ORDER BY seq"  # noqa: S608
            existing = db.execute(query, (CLOSING,)).fetchall()
            if existing:
                return [_row(r) for r in existing]
            rows = [_row(r) for r in db.execute(f"{query} LIMIT ?", (OPEN, b_max)).fetchall()]
            db.executemany(
                "UPDATE buffer SET slot = ? WHERE seq = ?", [(CLOSING, r.seq) for r in rows]
            )
            db.executemany(
                "UPDATE directory SET location = ? WHERE rid = ?",
                [(CLOSING, r.rid) for r in rows if r.op is Op.INS],
            )
            return rows

    def has_closing(self) -> bool:
        return self._count("SELECT COUNT(*) FROM buffer WHERE slot = ?", (CLOSING,)) > 0

    def store_ciphertexts(self, items: Sequence[tuple[int, bytes]]) -> None:
        """Persist sealed payloads by buffer seq, before upload (SPEC-QUESTION 5)."""
        with self._tx() as db:
            db.executemany(
                "UPDATE buffer SET ciphertext = ? WHERE seq = ?",
                [(ct, seq) for seq, ct in items],
            )

    def commit_batch(self, meta: IndexMeta, ins_rids: Sequence[bytes], purge_deleted: bool) -> None:
        """Manifest entry, directory locations, drop closing buffer: one transaction (7.3 5-6).

        With purge_deleted, the payloads of this batch's records that were deleted while it
        was closing are queued for deletion (SPEC-QUESTION 22).
        """
        location = meta.index_id.hex()
        with self._tx() as db:
            epoch = self._bump_epoch(db)
            db.execute(
                "INSERT INTO manifest (index_id, level, tier, n, m2, min_ts, max_ts, c) "
                "VALUES (?, 0, 'cloud', ?, ?, ?, ?, ?)",
                (meta.index_id, meta.n, meta.m2, meta.min_ts, meta.max_ts, _encode_c(meta.c)),
            )
            db.execute("DELETE FROM pending_index WHERE index_id = ?", (meta.index_id,))
            db.executemany(
                "UPDATE directory SET location = ? WHERE rid = ?",
                [(location, rid) for rid in ins_rids],
            )
            db.execute("DELETE FROM buffer WHERE slot = ?", (CLOSING,))
            if purge_deleted:
                pending = db.execute(
                    "SELECT rid FROM directory WHERE location = ? AND state = ?",
                    (location, RecordState.DELETE_PENDING.value),
                ).fetchall()
                db.executemany(
                    "INSERT INTO gc_queue (kind, item, retire_epoch) VALUES (?, ?, ?)",
                    [(GC_PAYLOAD, row[0], epoch) for row in pending],
                )
        self._epoch = epoch

    # --- Orphan log -------------------------------------------------------------------

    def add_pending_index(self, index_id: bytes, kind: str) -> None:
        """Log an index_id before its upload, so a crash cannot leave an unknown orphan."""
        with self._tx() as db:
            db.execute(
                "INSERT OR REPLACE INTO pending_index (index_id, kind) VALUES (?, ?)",
                (index_id, kind),
            )

    def pending_indexes(self, kind: str | None = None) -> list[bytes]:
        """Uploaded or partly uploaded indexes that never reached the manifest."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT index_id FROM pending_index WHERE (? IS NULL OR kind = ?)", (kind, kind)
            ).fetchall()
        return [row[0] for row in rows]

    def remove_pending(self, index_ids: Sequence[bytes]) -> None:
        with self._tx() as db:
            db.executemany(
                "DELETE FROM pending_index WHERE index_id = ?", [(i,) for i in index_ids]
            )

    # --- Consolidation (7.5) ----------------------------------------------------------

    def manifest(self) -> tuple[ManifestEntry, ...]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {_MANIFEST_COLUMNS} FROM manifest ORDER BY seq"  # noqa: S608
            ).fetchall()
        return tuple(_manifest_entry(r) for r in rows)

    def merge_job(self) -> tuple[int, list[bytes]] | None:
        """The merge in progress: its level and the index_ids being merged."""
        with self._lock:
            row = self._conn.execute("SELECT level, old_ids FROM merge_job").fetchone()
        if row is None:
            return None
        blob: bytes = row[1]
        return row[0], [blob[i : i + INDEX_ID_LEN] for i in range(0, len(blob), INDEX_ID_LEN)]

    def start_merge(self, level: int, old_ids: Sequence[bytes]) -> None:
        with self._tx() as db:
            db.execute(
                "INSERT INTO merge_job (id, level, old_ids) VALUES (1, ?, ?)",
                (level, b"".join(old_ids)),
            )

    def rekey_map(self) -> dict[bytes, tuple[bytes, bytes]]:
        """old rid -> (new rid, ciphertext under the new rid's key), for the merge in progress."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT old_rid, new_rid, ciphertext FROM merge_rekey"
            ).fetchall()
        return {row[0]: (row[1], row[2]) for row in rows}

    def add_rekey(self, items: Sequence[tuple[bytes, bytes, bytes]]) -> None:
        """Persist (old rid, new rid, ciphertext) before upload (SPEC-QUESTION 5)."""
        with self._tx() as db:
            db.executemany(
                "INSERT INTO merge_rekey (old_rid, new_rid, ciphertext) VALUES (?, ?, ?)", items
            )

    def commit_merge(
        self,
        level: int,
        meta: IndexMeta | None,
        old_ids: Sequence[bytes],
        cancelled: Collection[bytes],
        renames: Mapping[bytes, bytes],
        kept_ins: Sequence[bytes],
        purge: Collection[bytes],
    ) -> None:
        """7.5 step 7 as one transaction, and step 8 queued.

        Adds the new entry (if anything survived), removes the old ones, drops the directory
        entries of cancelled records (SPEC-QUESTION 24), switches rekeyed records to their new
        rid (SPEC-QUESTION 6), points every surviving INS at the new index, and queues the old
        indexes and the purge set for deletion once no snapshot needs them.
        """
        with self._tx() as db:
            epoch = self._bump_epoch(db)
            if meta is not None:
                db.execute(
                    "INSERT INTO manifest (index_id, level, tier, n, m2, min_ts, max_ts, c) "
                    "VALUES (?, ?, 'cloud', ?, ?, ?, ?, ?)",
                    (
                        meta.index_id,
                        level,
                        meta.n,
                        meta.m2,
                        meta.min_ts,
                        meta.max_ts,
                        _encode_c(meta.c),
                    ),
                )
                db.execute("DELETE FROM pending_index WHERE index_id = ?", (meta.index_id,))
                location = meta.index_id.hex()
                # SPEC-QUESTION: 25  the handle the DO deletes by stays; only the storage rid moves
                db.executemany(
                    "UPDATE directory SET rid = ? WHERE rid = ?",
                    [(new, old) for old, new in renames.items()],
                )
                db.executemany(
                    "UPDATE directory SET location = ? WHERE rid = ?",
                    [(location, rid) for rid in kept_ins],
                )
            db.executemany("DELETE FROM manifest WHERE index_id = ?", [(i,) for i in old_ids])
            # SPEC-QUESTION: 24  cancelled records leave the directory here, not at step 3
            db.executemany("DELETE FROM directory WHERE rid = ?", [(r,) for r in cancelled])
            db.executemany(
                "INSERT INTO gc_queue (kind, item, retire_epoch) VALUES (?, ?, ?)",
                [(GC_INDEX, i, epoch) for i in old_ids] + [(GC_PAYLOAD, r, epoch) for r in purge],
            )
            db.execute("DELETE FROM merge_job")
            db.execute("DELETE FROM merge_rekey")
        self._epoch = epoch

    # --- Query (7.4) and snapshots ------------------------------------------------------

    def acquire_snapshot(
        self, lo: int, hi: int, t1: int | None, t2: int | None, now: float
    ) -> Snapshot:
        """Read the manifest and the matching buffer rows atomically (SPEC-QUESTION 17), and
        register the snapshot so that nothing it references is deleted (SPEC-QUESTION 7).
        The caller must call release_snapshot."""
        with self._lock:
            manifest = self.manifest()
            rows = self._conn.execute(
                f"SELECT {_ROW_COLUMNS} FROM buffer "  # noqa: S608
                "WHERE a BETWEEN ? AND ? AND (? IS NULL OR ts >= ?) AND (? IS NULL OR ts <= ?)",
                (lo, hi, t1, t1, t2, t2),
            ).fetchall()
            handle = self._next_handle
            self._next_handle += 1
            self._active[handle] = (self._epoch, now)
            return Snapshot(manifest, tuple(_row(r) for r in rows), self._epoch, handle, now)

    def release_snapshot(self, handle: int) -> None:
        with self._lock:
            self._active.pop(handle, None)

    def gc_due(self, now: float, timeout: float) -> list[GCItem]:
        """Queued deletions that no snapshot still needs.

        An item retired at epoch E is needed by snapshots that saw an epoch below E.
        A snapshot older than the timeout no longer holds anything back.
        """
        with self._lock:
            epochs = [e for e, started in self._active.values() if now - started <= timeout]
            floor = min(epochs) if epochs else None
            rows = self._conn.execute(
                "SELECT seq, kind, item, retire_epoch FROM gc_queue ORDER BY seq"
            ).fetchall()
        return [GCItem(r[0], r[1], r[2]) for r in rows if floor is None or r[3] <= floor]

    def gc_done(self, seqs: Sequence[int]) -> None:
        with self._tx() as db:
            db.executemany("DELETE FROM gc_queue WHERE seq = ?", [(s,) for s in seqs])

    # --- ACL (Section 2): users, their role and the hash of their bearer token ---------

    def add_user(self, name: str, role: str, token_hash: str) -> None:
        """Raises KeyError if the name is taken."""
        if role not in (ROLE_DO, ROLE_DU):
            raise ValueError("role must be do or du")
        try:
            with self._tx() as db:
                db.execute(
                    "INSERT INTO users (name, role, token_hash) VALUES (?, ?, ?)",
                    (name, role, token_hash),
                )
        except sqlite3.IntegrityError as exc:
            raise KeyError(name) from exc

    def remove_user(self, name: str) -> bool:
        """Revocation: takes effect on the user's next request."""
        with self._tx() as db:
            return db.execute("DELETE FROM users WHERE name = ?", (name,)).rowcount > 0

    def user_for(self, token_hash: str) -> tuple[str, str] | None:
        """(name, role) of the user holding this token, if any."""
        with self._lock:
            row = self._conn.execute(
                "SELECT name, role FROM users WHERE token_hash = ?", (token_hash,)
            ).fetchone()
        return None if row is None else (row[0], row[1])

    # --- Stats ------------------------------------------------------------------------

    def open_count(self) -> int:
        return self._count("SELECT COUNT(*) FROM buffer WHERE slot = ?", (OPEN,))

    def counts(self) -> dict[str, int]:
        with self._lock:
            return {
                "indexes": self._count("SELECT COUNT(*) FROM manifest", ()),
                "open_tuples": self.open_count(),
                "closing_tuples": self._count(
                    "SELECT COUNT(*) FROM buffer WHERE slot = ?", (CLOSING,)
                ),
                "directory_records": self._count("SELECT COUNT(*) FROM directory", ()),
                "gc_pending": self._count("SELECT COUNT(*) FROM gc_queue", ()),
                "users": self._count("SELECT COUNT(*) FROM users", ()),
                # SPEC-QUESTION: 12
                "clamped": self._count(
                    "SELECT COALESCE(SUM(value), 0) FROM counters WHERE name = 'clamped'", ()
                ),
            }

    def _count(self, sql: str, params: tuple[object, ...]) -> int:
        with self._lock:
            return int(self._conn.execute(sql, params).fetchone()[0])
