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
from dataclasses import dataclass, field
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
    c BLOB,
    region_id INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS directory (
    handle BLOB PRIMARY KEY,
    rid BLOB NOT NULL UNIQUE,
    a INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    state TEXT NOT NULL,
    location TEXT NOT NULL,
    vid BLOB NOT NULL,
    seq INTEGER,
    rsu_id INTEGER,
    region_id INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS directory_location ON directory (location);
CREATE UNIQUE INDEX IF NOT EXISTS directory_vid_seq ON directory (vid, seq);
CREATE INDEX IF NOT EXISTS directory_vid ON directory (vid, state);
CREATE TABLE IF NOT EXISTS buffer (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    slot TEXT NOT NULL,
    op INTEGER NOT NULL,
    rid BLOB NOT NULL,
    a INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    payload BLOB,
    ciphertext BLOB,
    region_id INTEGER NOT NULL,
    vid BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS buffer_region ON buffer (slot, region_id, seq);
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
    token_hash TEXT NOT NULL UNIQUE,
    url TEXT
);
CREATE TABLE IF NOT EXISTS chain (
    vid BLOB NOT NULL,
    seq INTEGER NOT NULL,
    record_hash BLOB NOT NULL,
    status INTEGER NOT NULL,
    handle BLOB NOT NULL,
    rsu_id INTEGER NOT NULL,
    PRIMARY KEY (vid, seq)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS expectations (
    vid BLOB NOT NULL,
    seq INTEGER NOT NULL,
    prev_hash BLOB NOT NULL,
    PRIMARY KEY (vid, seq)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS gaps (
    vid BLOB NOT NULL,
    seq INTEGER NOT NULL,
    opened_at INTEGER NOT NULL,
    alarmed INTEGER NOT NULL,
    PRIMARY KEY (vid, seq)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS chain_reset (
    vid BLOB PRIMARY KEY,
    next_seq INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS alarms (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time INTEGER NOT NULL,
    kind TEXT NOT NULL,
    vid BLOB,
    seq INTEGER,
    rsu_id INTEGER,
    region_id INTEGER,
    detail TEXT
);
CREATE TABLE IF NOT EXISTS refusals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time INTEGER NOT NULL,
    kind TEXT NOT NULL,
    rsu_id INTEGER NOT NULL,
    digest BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS flush_log (
    rsu_id INTEGER NOT NULL,
    flush_id BLOB NOT NULL,
    acks BLOB NOT NULL,
    PRIMARY KEY (rsu_id, flush_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS staging_alarm (
    region_id INTEGER PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS region_build (
    region_id INTEGER PRIMARY KEY,
    last_build_ms INTEGER NOT NULL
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
# P2 §10, SPEC-QUESTION 48: the region of Phase 1 (direct_ingest) inserts. RSU regions are
# uint32, so a negative id never collides with one.
DIRECT_REGION = -1


class RecordState(Enum):
    LIVE = "LIVE"
    DELETE_PENDING = "DELETE_PENDING"


class Alarm(NamedTuple):
    """One entry of the alarm log (P2 §7.2, §7.3), readable by admin."""

    id: int
    time_ms: int
    kind: str
    vid: bytes | None
    seq: int | None
    rsu_id: int | None
    region_id: int | None
    detail: str | None


class UnknownRecord(Exception):
    """Delete of a rid that is not in the directory."""


class AlreadyDeleted(Exception):
    """Delete of a rid that is already DELETE_PENDING."""


class DirEntry(NamedTuple):
    a: int
    ts: int
    state: RecordState
    location: str  # "open", "closing" or the index_id in hex (SPEC-QUESTION 8)
    vid: bytes = b""
    region_id: int = DIRECT_REGION


class HandleEntry(NamedTuple):
    """A directory entry found by handle (P2 §5.3)."""

    rid: bytes
    vid: bytes
    seq: int | None
    rsu_id: int | None
    region_id: int
    state: RecordState
    location: str


class BufferRow(NamedTuple):
    seq: int
    op: Op
    rid: bytes
    a: int
    ts: int
    payload: bytes | None  # plaintext P bytes; a tombstone has none
    ciphertext: bytes | None  # set once, before upload (SPEC-QUESTION 5)
    region_id: int = DIRECT_REGION
    vid: bytes = b""  # a tombstone carries its record's vid (P2 §7.3, k_min)


class NewRecord(NamedTuple):
    handle: bytes  # given to the DO; never sent to the CS
    rid: bytes  # storage rid, drawn independently (7.1 step 2)
    a: int
    ts: int
    payload: bytes
    vid: bytes = b""
    seq: int | None = None  # None for a Phase 1 insert (SPEC-QUESTION 48)
    rsu_id: int | None = None  # the forwarding RSU (P2 §5.3)
    region_id: int = DIRECT_REGION


class GCItem(NamedTuple):
    seq: int
    kind: str  # GC_INDEX or GC_PAYLOAD
    item: bytes  # index_id or rid


@dataclass(frozen=True)
class ManifestEntry:
    meta: IndexMeta
    level: int
    tier: str
    region_id: int = DIRECT_REGION


@dataclass(frozen=True)
class Snapshot:
    manifest: tuple[ManifestEntry, ...]
    buffer: tuple[BufferRow, ...]  # open and closing rows that pass the query's filters
    epoch: int  # manifest version this snapshot saw
    handle: int  # for release_snapshot
    started: float  # monotonic seconds
    # P2 §8 step 4: which of the asked (vid, seq) are in the chain table, and the
    # directory's (storage rid, vid) of each asked handle that exists
    chain_present: frozenset[tuple[bytes, int]] = frozenset()
    handle_owners: Mapping[bytes, tuple[bytes, bytes]] = field(default_factory=dict)


def _encode_c(c: tuple[int, ...] | None) -> bytes | None:
    return None if c is None else struct.pack(f">{len(c)}I", *c)


def _decode_c(blob: bytes | None) -> tuple[int, ...] | None:
    return None if blob is None else struct.unpack(f">{len(blob) // 4}I", blob)


_ROW_COLUMNS = "seq, op, rid, a, ts, payload, ciphertext, region_id, vid"
_MANIFEST_COLUMNS = "index_id, n, m2, min_ts, max_ts, c, level, tier, region_id"


def _row(values: Sequence[object]) -> BufferRow:
    seq, op, rid, a, ts, payload, ciphertext, region_id, vid = values
    return BufferRow(
        seq,  # type: ignore[arg-type]
        Op(op),  # type: ignore[arg-type]
        rid,  # type: ignore[arg-type]
        a,  # type: ignore[arg-type]
        ts,  # type: ignore[arg-type]
        payload,  # type: ignore[arg-type]
        ciphertext,  # type: ignore[arg-type]
        region_id,  # type: ignore[arg-type]
        vid,  # type: ignore[arg-type]
    )


def _manifest_entry(r: Sequence[object]) -> ManifestEntry:
    index_id, n, m2, min_ts, max_ts, c, level, tier, region_id = r
    meta = IndexMeta(index_id, n, m2, min_ts, max_ts, _decode_c(c))  # type: ignore[arg-type]
    return ManifestEntry(meta, level, tier, region_id)  # type: ignore[arg-type]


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
            self.add_records_in(db, records, clamped)

    def add_records_in(
        self, db: sqlite3.Connection, records: Sequence[NewRecord], clamped: int
    ) -> None:
        """add_records inside the caller's transaction (P2 §7.1 step 4). Each record goes to
        its region's staging buffer (P2 §7.3)."""
        db.executemany(
            "INSERT INTO buffer (slot, op, rid, a, ts, payload, region_id, vid) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [(OPEN, int(Op.INS), r.rid, r.a, r.ts, r.payload, r.region_id, r.vid) for r in records],
        )
        db.executemany(
            "INSERT INTO directory (handle, rid, a, ts, state, location, vid, seq, rsu_id, "
            "region_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    r.handle,
                    r.rid,
                    r.a,
                    r.ts,
                    RecordState.LIVE.value,
                    OPEN,
                    r.vid,
                    r.seq,
                    r.rsu_id,
                    r.region_id,
                )
                for r in records
            ],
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
            return self.delete_in(db, handle)

    def delete_in(self, db: sqlite3.Connection, handle: bytes) -> str:
        """delete_record inside the caller's transaction. The tombstone goes to the staging
        buffer of the record's own region, with the record's vid (P2 §9.1)."""
        row = db.execute(
            "SELECT rid, a, ts, state, location, region_id, vid FROM directory WHERE handle = ?",
            (handle,),
        ).fetchone()
        if row is None:
            raise UnknownRecord
        rid, a, ts, state, location, region_id, vid = row
        if state == RecordState.DELETE_PENDING.value:
            raise AlreadyDeleted
        if location == OPEN:
            db.execute("DELETE FROM buffer WHERE rid = ? AND slot = ?", (rid, OPEN))
            db.execute("DELETE FROM directory WHERE rid = ?", (rid,))
            return str(location)
        # SPEC-QUESTION: 8  a record in the closing buffer gets a tombstone, as if indexed
        db.execute(
            "INSERT INTO buffer (slot, op, rid, a, ts, region_id, vid) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (OPEN, int(Op.DEL), rid, a, ts, region_id, vid),
        )
        db.execute(
            "UPDATE directory SET state = ? WHERE rid = ?",
            (RecordState.DELETE_PENDING.value, rid),
        )
        return str(location)

    def by_handle(self, handle: bytes, db: sqlite3.Connection | None = None) -> HandleEntry | None:
        """Directory lookup by handle (P2 §5.3)."""
        with self._lock:
            row = (
                (db or self._conn)
                .execute(
                    "SELECT rid, vid, seq, rsu_id, region_id, state, location FROM directory "
                    "WHERE handle = ?",
                    (handle,),
                )
                .fetchone()
            )
        if row is None:
            return None
        rid, vid, seq, rsu_id, region_id, state, location = row
        return HandleEntry(rid, vid, seq, rsu_id, region_id, RecordState(state), location)

    def live_handles_of(self, vid: bytes) -> list[bytes]:
        """Handles of every LIVE record of one vehicle (P2 §9.1 delete_by_vid)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT handle FROM directory WHERE vid = ? AND state = ?",
                (vid, RecordState.LIVE.value),
            ).fetchall()
        return [bytes(r[0]) for r in rows]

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
        """Directory lookup by storage rid (P2 §5.3)."""
        found: dict[bytes, DirEntry] = {}
        with self._lock:
            for rid in rids:
                row = self._conn.execute(
                    "SELECT a, ts, state, location, vid, region_id FROM directory WHERE rid = ?",
                    (rid,),
                ).fetchone()
                if row is not None:
                    found[rid] = DirEntry(
                        row[0], row[1], RecordState(row[2]), row[3], row[4], row[5]
                    )
        return found

    # --- Build batch (7.3) ------------------------------------------------------------

    def close_batch(self, region_id: int, n: int) -> list[BufferRow]:
        """Swap: the oldest n open rows of one region become its closing buffer (7.3 step 1;
        P2 §7.3 chooses n). An existing closing buffer of the region, left by a failed build,
        is returned instead.
        """
        with self._tx() as db:
            query = (
                f"SELECT {_ROW_COLUMNS} FROM buffer "  # noqa: S608
                "WHERE slot = ? AND region_id = ? ORDER BY seq"
            )
            existing = db.execute(query, (CLOSING, region_id)).fetchall()
            if existing:
                return [_row(r) for r in existing]
            rows = [
                _row(r) for r in db.execute(f"{query} LIMIT ?", (OPEN, region_id, n)).fetchall()
            ]
            db.executemany(
                "UPDATE buffer SET slot = ? WHERE seq = ?", [(CLOSING, r.seq) for r in rows]
            )
            db.executemany(
                "UPDATE directory SET location = ? WHERE rid = ?",
                [(CLOSING, r.rid) for r in rows if r.op is Op.INS],
            )
            return rows

    def last_builds(self) -> dict[int, int]:
        """region_id -> wall-clock ms of its last build (SPEC-QUESTION 61)."""
        with self._lock:
            rows = self._conn.execute("SELECT region_id, last_build_ms FROM region_build")
            return {int(r[0]): int(r[1]) for r in rows.fetchall()}

    def closing_regions(self) -> list[int]:
        """Regions with a closing buffer, left by an interrupted build."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT region_id FROM buffer WHERE slot = ? ORDER BY region_id",
                (CLOSING,),
            ).fetchall()
        return [int(r[0]) for r in rows]

    def staging_regions(self) -> list[int]:
        """Regions whose staging buffer holds any tuple."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT region_id FROM buffer WHERE slot = ? ORDER BY region_id", (OPEN,)
            ).fetchall()
        return [int(r[0]) for r in rows]

    def staged_vids(self, region_id: int) -> list[bytes]:
        """The vid of each tuple in a region's staging buffer, oldest first (P2 §7.3). A
        tombstone carries its record's vid."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT vid FROM buffer WHERE slot = ? AND region_id = ? ORDER BY seq",
                (OPEN, region_id),
            ).fetchall()
        return [bytes(r[0]) for r in rows]

    def store_ciphertexts(self, items: Sequence[tuple[int, bytes]]) -> None:
        """Persist sealed payloads by buffer seq, before upload (SPEC-QUESTION 5)."""
        with self._tx() as db:
            db.executemany(
                "UPDATE buffer SET ciphertext = ? WHERE seq = ?",
                [(ct, seq) for seq, ct in items],
            )

    def commit_batch(
        self,
        meta: IndexMeta,
        region_id: int,
        ins_rids: Sequence[bytes],
        purge_deleted: bool,
        built_at_ms: int | None = None,
    ) -> None:
        """Manifest entry, directory locations, drop closing buffer: one transaction (7.3 5-6).

        With purge_deleted, the payloads of this batch's records that were deleted while it
        was closing are queued for deletion (SPEC-QUESTION 22).
        """
        location = meta.index_id.hex()
        with self._tx() as db:
            epoch = self._bump_epoch(db)
            db.execute(
                "INSERT INTO manifest (index_id, level, tier, n, m2, min_ts, max_ts, c, "
                "region_id) VALUES (?, 0, 'cloud', ?, ?, ?, ?, ?, ?)",
                (
                    meta.index_id,
                    meta.n,
                    meta.m2,
                    meta.min_ts,
                    meta.max_ts,
                    _encode_c(meta.c),
                    region_id,
                ),
            )
            db.execute("DELETE FROM pending_index WHERE index_id = ?", (meta.index_id,))
            db.executemany(
                "UPDATE directory SET location = ? WHERE rid = ?",
                [(location, rid) for rid in ins_rids],
            )
            db.execute("DELETE FROM buffer WHERE slot = ? AND region_id = ?", (CLOSING, region_id))
            if built_at_ms is not None:  # SPEC-QUESTION: 61  Delta survives a restart
                db.execute(
                    "INSERT OR REPLACE INTO region_build (region_id, last_build_ms) VALUES (?, ?)",
                    (region_id, built_at_ms),
                )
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
        region_id: int = DIRECT_REGION,
    ) -> None:
        """7.5 step 7 as one transaction, and step 8 queued. The new index keeps the region of
        the indexes it merges (P2 §7.4).

        Adds the new entry (if anything survived), removes the old ones, drops the directory
        entries of cancelled records (SPEC-QUESTION 24), switches rekeyed records to their new
        rid (SPEC-QUESTION 6), points every surviving INS at the new index, and queues the old
        indexes and the purge set for deletion once no snapshot needs them.
        """
        with self._tx() as db:
            epoch = self._bump_epoch(db)
            if meta is not None:
                db.execute(
                    "INSERT INTO manifest (index_id, level, tier, n, m2, min_ts, max_ts, c, "
                    "region_id) VALUES (?, ?, 'cloud', ?, ?, ?, ?, ?, ?)",
                    (
                        meta.index_id,
                        level,
                        meta.n,
                        meta.m2,
                        meta.min_ts,
                        meta.max_ts,
                        _encode_c(meta.c),
                        region_id,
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
        self,
        lo: int,
        hi: int,
        t1: int | None,
        t2: int | None,
        now: float,
        regions: Collection[int] | None = None,
        chain_keys: Collection[tuple[bytes, int]] = (),
        handles: Collection[bytes] = (),
    ) -> Snapshot:
        """Read the manifest and the matching buffer rows atomically (SPEC-QUESTION 17), and
        register the snapshot so that nothing it references is deleted (SPEC-QUESTION 7).
        The caller must call release_snapshot.

        P2 §8 step 4: ``regions`` limits the buffer rows to those regions (None: all), and
        the chain table and directory are read for the given keys in the same snapshot.
        """
        with self._lock:
            manifest = self.manifest()
            rows = self._conn.execute(
                f"SELECT {_ROW_COLUMNS} FROM buffer "  # noqa: S608
                "WHERE a BETWEEN ? AND ? AND (? IS NULL OR ts >= ?) AND (? IS NULL OR ts <= ?)",
                (lo, hi, t1, t1, t2, t2),
            ).fetchall()
            buffer = tuple(_row(r) for r in rows)
            if regions is not None:
                wanted = set(regions)
                buffer = tuple(r for r in buffer if r.region_id in wanted)
            present = frozenset(
                key
                for key in chain_keys
                if self._conn.execute(
                    "SELECT 1 FROM chain WHERE vid = ? AND seq = ?", key
                ).fetchone()
                is not None
            )
            owners: dict[bytes, tuple[bytes, bytes]] = {}
            for h in handles:
                row = self._conn.execute(
                    "SELECT rid, vid FROM directory WHERE handle = ?", (h,)
                ).fetchone()
                if row is not None:
                    owners[h] = (bytes(row[0]), bytes(row[1]))
            handle = self._next_handle
            self._next_handle += 1
            self._active[handle] = (self._epoch, now)
            return Snapshot(manifest, buffer, self._epoch, handle, now, present, owners)

    def rsu_ids(self, keys: Collection[tuple[bytes, int]]) -> dict[tuple[bytes, int], int | None]:
        """The forwarding rsu_id of records by (vid, seq) (P2 §5.3, §8 step 8)."""
        out: dict[tuple[bytes, int], int | None] = {}
        with self._lock:
            for vid, seq in keys:
                row = self._conn.execute(
                    "SELECT rsu_id FROM directory WHERE vid = ? AND seq = ?", (vid, seq)
                ).fetchone()
                if row is not None:
                    out[(vid, seq)] = row[0]
        return out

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

    # --- Alarm log (P2 §7.2, §7.3) ---------------------------------------------------

    def add_alarm_in(
        self,
        db: sqlite3.Connection,
        time_ms: int,
        kind: str,
        vid: bytes | None = None,
        seq: int | None = None,
        rsu_id: int | None = None,
        region_id: int | None = None,
        detail: str | None = None,
    ) -> None:
        db.execute(
            "INSERT INTO alarms (time, kind, vid, seq, rsu_id, region_id, detail) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (time_ms, kind, vid, seq, rsu_id, region_id, detail),
        )

    def add_alarm(self, time_ms: int, kind: str, **fields: object) -> None:
        with self._tx() as db:
            self.add_alarm_in(db, time_ms, kind, **fields)  # type: ignore[arg-type]

    def alarms(self, since_id: int = 0) -> list[Alarm]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, time, kind, vid, seq, rsu_id, region_id, detail FROM alarms "
                "WHERE id > ? ORDER BY id",
                (since_id,),
            ).fetchall()
        return [Alarm(*r) for r in rows]

    def staging_overflow(self, region_id: int, overflowing: bool, time_ms: int) -> bool:
        """Raise STAGING_OVERFLOW once per region until it clears (SPEC-QUESTION 47).
        True if an alarm was raised now."""
        with self._tx() as db:
            raised = db.execute(
                "SELECT 1 FROM staging_alarm WHERE region_id = ?", (region_id,)
            ).fetchone()
            if not overflowing:
                if raised is not None:
                    db.execute("DELETE FROM staging_alarm WHERE region_id = ?", (region_id,))
                return False
            if raised is not None:
                return False
            db.execute("INSERT INTO staging_alarm (region_id) VALUES (?)", (region_id,))
            self.add_alarm_in(db, time_ms, "STAGING_OVERFLOW", region_id=region_id)
            return True

    # --- Stats ------------------------------------------------------------------------

    def open_count(self, region_id: int | None = None) -> int:
        if region_id is None:
            return self._count("SELECT COUNT(*) FROM buffer WHERE slot = ?", (OPEN,))
        return self._count(
            "SELECT COUNT(*) FROM buffer WHERE slot = ? AND region_id = ?", (OPEN, region_id)
        )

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
