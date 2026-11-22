"""PCS ingest: flushes from RSUs (P2 §7.1), envelope processing (§7.2), gap alarms.

A flush is processed under the maintenance lock and in one SQLite transaction that also
writes the chain, expectation and gap tables, the alarm and refusal logs, and the flush's
acks. Acks are returned only after that transaction commits, so no ack precedes a durable
record. A retried flush, (rsu_id, flush_id) already logged, gets the stored acks back byte for
byte (SPEC-QUESTION 53), dummy acks included.

Every envelope gets exactly one 93-byte ack: a real one under its k_ack, or a dummy one when
it cannot be opened, fails authentication or the origin check (SPEC-QUESTION 57).
"""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import NamedTuple

from rangesse import envelope
from rangesse.crypto import HpkePrivateKey
from rangesse.encoding import PayloadPlain, encode_payload
from rangesse.envelope import (
    ACK_WIRE_LEN,
    ZERO_HANDLE,
    AckPlain,
    AckStatus,
    AuthFailed,
    EnvelopeBody,
    EnvType,
    OpenFailed,
)
from rangesse.pcs import core
from rangesse.pcs.core import PCS
from rangesse.pcs.registry import Registry, RsuEntry
from rangesse.pcs.state import NewRecord, PCSState, RecordState

MAX_GAP = 1024  # P2 §7.2 step 6.2
FLUSH_ID_LEN = 16

# Alarm kinds (P2 §7.2, §7.3; SPEC-QUESTION 46, 47, 59)
RSU_MISMATCH = "RSU_MISMATCH"
EQUIVOCATION = "EQUIVOCATION"
CHAIN_BREAK = "CHAIN_BREAK"
GAP_TOO_LARGE = "GAP_TOO_LARGE"
GAP_TIMEOUT = "GAP_TIMEOUT"
CHAIN_RESET = "CHAIN_RESET"
# Refusal kinds: logged, never alarmed (P2 §5.2)
OPEN_FAILED = "OPEN_FAILED"
AUTH_FAILED = "AUTH_FAILED"


class FlushRejected(ValueError):
    """A flush whose body names another RSU than its token, or is malformed (#53)."""


class ChainEntry(NamedTuple):
    record_hash: bytes
    status: AckStatus
    handle: bytes
    rsu_id: int


@dataclass
class _Flush:
    """What one flush changes outside its transaction, applied after commit."""

    rsu: RsuEntry
    now_ms: int
    purges: list[tuple[bytes, str]] = field(default_factory=list)  # (rid, location)
    regions: set[int] = field(default_factory=set)


class Ingest:
    def __init__(
        self, pcs: PCS, state: PCSState, registry: Registry, hpke_key: HpkePrivateKey
    ) -> None:
        self._pcs = pcs
        self._state = state
        self._registry = registry
        self._key = hpke_key
        self._cfg = pcs.config

    # --- 7.1 Flush handling ---------------------------------------------------------

    def flush(
        self, rsu: RsuEntry, body_rsu_id: int, flush_id: bytes, envelopes: Sequence[bytes]
    ) -> list[bytes]:
        """``rsu`` is the RSU the bearer token belongs to (7.1 step 1)."""
        if body_rsu_id != rsu.rsu_id:  # SPEC-QUESTION: 53
            raise FlushRejected("flush names another RSU than its token")
        if len(flush_id) != FLUSH_ID_LEN:
            raise FlushRejected("flush_id must be 16 bytes")
        stored = self._logged(rsu.rsu_id, flush_id)
        if stored is not None:  # step 2: a retry gets the same acks
            return stored
        work = _Flush(rsu, self._pcs.now_ms())
        with self._pcs.maintenance, self._state.transaction() as db:
            # Checked again inside the transaction: two retries may race
            again = self._logged_in(db, rsu.rsu_id, flush_id)
            if again is not None:
                return again
            acks = [self._envelope(db, wire, work) for wire in envelopes]  # step 3
            core.crash_point("ingest:before_commit")
            db.execute(  # step 4: the flush_id and its acks, in the same transaction
                "INSERT INTO flush_log (rsu_id, flush_id, acks) VALUES (?, ?, ?)",
                (rsu.rsu_id, flush_id, b"".join(acks)),
            )
        core.crash_point("ingest:after_commit")
        for rid, location in work.purges:
            self._pcs.after_delete(rid, location)
        for region in work.regions:
            self._pcs.staged(region)
        return acks

    def _logged(self, rsu_id: int, flush_id: bytes) -> list[bytes] | None:
        with self._state.reader() as db:
            return self._logged_in(db, rsu_id, flush_id)

    @staticmethod
    def _logged_in(db: sqlite3.Connection, rsu_id: int, flush_id: bytes) -> list[bytes] | None:
        row = db.execute(
            "SELECT acks FROM flush_log WHERE rsu_id = ? AND flush_id = ?", (rsu_id, flush_id)
        ).fetchone()
        if row is None:
            return None
        blob: bytes = row[0]
        return [blob[i : i + ACK_WIRE_LEN] for i in range(0, len(blob), ACK_WIRE_LEN)]

    # --- 7.2 Envelope processing ----------------------------------------------------

    def _envelope(self, db: sqlite3.Connection, wire: bytes, work: _Flush) -> bytes:
        fwd = work.rsu.rsu_id
        d = envelope.digest(wire)
        try:  # steps 1 and 2
            opened = envelope.open_envelope(wire, self._key, self._registry.active_key)
        except OpenFailed:
            return self._refuse(db, OPEN_FAILED, fwd, d, work.now_ms)
        except AuthFailed:
            return self._refuse(db, AUTH_FAILED, fwd, d, work.now_ms)
        b, rh = opened.body, opened.record_hash
        existing = self._chain(db, b.vid, b.seq)

        def ack(status: AckStatus, handle: bytes = ZERO_HANDLE) -> bytes:
            plain = AckPlain(status, b.vid, b.seq, handle)
            return envelope.seal_ack(b.k_ack, d, plain, self._pcs.rng)

        # Step 3: format (and a data field too long for this deployment's payload size P)
        # SPEC-QUESTION: 61
        bad_format = envelope.format_error(b) is not None or (
            b.type == EnvType.RECORD and b.data_len > self._cfg.max_data_len
        )
        if bad_format:
            # SPEC-QUESTION: 46  recorded only if (vid, seq) is new, and never past a huge gap
            if existing is None and self._gap_ok(db, b, work):
                self._record(db, b, rh, AckStatus.REJECTED, ZERO_HANDLE, fwd, work.now_ms)
            return ack(AckStatus.REJECTED)

        # Step 4: origin
        if b.rsu_id != fwd:
            self._alarm(db, work, RSU_MISMATCH, b, detail=f"envelope names RSU {b.rsu_id}")
            return envelope.dummy_ack(d, self._pcs.rng)  # SPEC-QUESTION: 57

        # Step 5: duplicate or equivocation
        if existing is not None:
            if existing.record_hash == rh:
                # SPEC-QUESTION: 45  DUPLICATE only for an accepted record
                if existing.status is AckStatus.ACCEPTED:
                    return ack(AckStatus.DUPLICATE, existing.handle)
                return ack(existing.status, existing.handle)
            self._alarm(db, work, EQUIVOCATION, b)
            return ack(AckStatus.REJECTED)

        # SPEC-QUESTION: 60  below a reset point (#46) and never seen: refused, not recorded
        floor = self._floor(db, b.vid)
        if floor is not None and b.seq < floor:
            return ack(AckStatus.REJECTED)

        # Step 6.2, first part: a gap too large is refused before anything is written
        if not self._gap_ok(db, b, work):
            return ack(AckStatus.REJECTED)

        # Step 6.1
        status: AckStatus | None = None
        if b.seq > 1 and b.seq != floor:
            prev = self._chain(db, b.vid, b.seq - 1)
            if prev is not None and prev.record_hash != b.prev_hash:
                self._alarm(db, work, CHAIN_BREAK, b, detail="prev_hash does not match seq - 1")
                status = AckStatus.REJECTED

        # Step 7: RECORD content
        if status is None and b.type == EnvType.RECORD:
            now = work.now_ms
            if not now - self._cfg.t_late_ms <= b.ts <= now + self._cfg.t_skew_ms:
                status = AckStatus.REJECTED

        # Step 8: apply
        handle = ZERO_HANDLE
        if status is None:
            if b.type == EnvType.RECORD:
                handle = self._apply_record(db, b, work)
                status = AckStatus.ACCEPTED
            else:
                status, handle = self._apply_delete(db, b, work)

        # Step 9 (with 6.2 to 6.4)
        self._record(db, b, rh, status, handle, fwd, work.now_ms)
        return ack(status, handle)

    def _refuse(self, db: sqlite3.Connection, kind: str, rsu_id: int, d: bytes, now: int) -> bytes:
        # SPEC-QUESTION: 61  refusals have their own log, apart from alarms
        db.execute(
            "INSERT INTO refusals (time, kind, rsu_id, digest) VALUES (?, ?, ?, ?)",
            (now, kind, rsu_id, d),
        )
        return envelope.dummy_ack(d, self._pcs.rng)

    def _alarm(
        self,
        db: sqlite3.Connection,
        work: _Flush,
        kind: str,
        b: EnvelopeBody,
        detail: str | None = None,
    ) -> None:
        self._state.add_alarm_in(
            db,
            work.now_ms,
            kind,
            vid=b.vid,
            seq=b.seq,
            rsu_id=work.rsu.rsu_id,
            region_id=work.rsu.region_id,
            detail=detail,
        )

    # --- Chain, expectation and gap tables (P2 §5.3, §7.2 step 6) ------------------------

    @staticmethod
    def _chain(db: sqlite3.Connection, vid: bytes, seq: int) -> ChainEntry | None:
        row = db.execute(
            "SELECT record_hash, status, handle, rsu_id FROM chain WHERE vid = ? AND seq = ?",
            (vid, seq),
        ).fetchone()
        if row is None:
            return None
        return ChainEntry(row[0], AckStatus(row[1]), row[2], row[3])

    @staticmethod
    def _floor(db: sqlite3.Connection, vid: bytes) -> int | None:
        row = db.execute("SELECT next_seq FROM chain_reset WHERE vid = ?", (vid,)).fetchone()
        return None if row is None else int(row[0])

    def _highest(self, db: sqlite3.Connection, vid: bytes) -> int:
        """The vehicle's highest seq: recorded, or set by reset_vehicle_chain."""
        row = db.execute("SELECT MAX(seq) FROM chain WHERE vid = ?", (vid,)).fetchone()
        highest = int(row[0]) if row[0] is not None else 0
        floor = self._floor(db, vid)
        return highest if floor is None else max(highest, floor - 1)

    def _gap_ok(self, db: sqlite3.Connection, b: EnvelopeBody, work: _Flush) -> bool:
        """Step 6.2: more than MAX_GAP missing seqs raises GAP_TOO_LARGE; the envelope is
        then refused and not recorded (SPEC-QUESTION 46)."""
        missing = b.seq - 1 - self._highest(db, b.vid)
        if missing > MAX_GAP:
            self._alarm(db, work, GAP_TOO_LARGE, b, detail=f"{missing} missing seqs")
            return False
        return True

    def _record(
        self,
        db: sqlite3.Connection,
        b: EnvelopeBody,
        rh: bytes,
        status: AckStatus,
        handle: bytes,
        rsu_id: int,
        now_ms: int,
    ) -> None:
        """Step 9, with the bookkeeping of 6.2 to 6.4 for a new (vid, seq)."""
        highest = self._highest(db, b.vid)
        floor = self._floor(db, b.vid)
        db.execute(
            "INSERT INTO chain (vid, seq, record_hash, status, handle, rsu_id) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (b.vid, b.seq, rh, int(status), handle, rsu_id),
        )
        # 6.2: seq - 1 missing: remember what it must hash to, and open the gaps
        if b.seq > 1 and b.seq != floor and self._chain(db, b.vid, b.seq - 1) is None:
            db.execute(
                "INSERT OR REPLACE INTO expectations (vid, seq, prev_hash) VALUES (?, ?, ?)",
                (b.vid, b.seq, b.prev_hash),
            )
            db.executemany(
                "INSERT OR IGNORE INTO gaps (vid, seq, opened_at, alarmed) VALUES (?, ?, ?, 0)",
                [(b.vid, m, now_ms) for m in range(highest + 1, b.seq)],
            )
        # 6.3: the successor arrived first and said what this record must hash to
        row = db.execute(
            "SELECT prev_hash FROM expectations WHERE vid = ? AND seq = ?", (b.vid, b.seq + 1)
        ).fetchone()
        if row is not None:
            if row[0] != rh:
                self._state.add_alarm_in(
                    db,
                    now_ms,
                    CHAIN_BREAK,
                    vid=b.vid,
                    seq=b.seq,
                    rsu_id=rsu_id,
                    detail="does not match the prev_hash of seq + 1",
                )
            db.execute("DELETE FROM expectations WHERE vid = ? AND seq = ?", (b.vid, b.seq + 1))
        # 6.4
        db.execute("DELETE FROM gaps WHERE vid = ? AND seq = ?", (b.vid, b.seq))

    # --- Step 8: apply --------------------------------------------------------------

    def _apply_record(self, db: sqlite3.Connection, b: EnvelopeBody, work: _Flush) -> bytes:
        a = max(0, min(self._cfg.m - 1, b.speed))  # P1 7.1 clamp
        payload = encode_payload(PayloadPlain(b.vid, b.ts, a, b.payload, b.seq), self._cfg.p)
        rng = self._pcs.rng
        handle, rid = rng.rid(), rng.rid()  # drawn independently (P1 7.1 step 2)
        region = work.rsu.region_id  # from the RSU registry, never from rsu_id (P2 §12)
        record = NewRecord(handle, rid, a, b.ts, payload, b.vid, b.seq, work.rsu.rsu_id, region)
        self._state.add_records_in(db, [record], int(a != b.speed))
        work.regions.add(region)
        return handle

    def _apply_delete(
        self, db: sqlite3.Connection, b: EnvelopeBody, work: _Flush
    ) -> tuple[AckStatus, bytes]:
        """P2 §9.1: the handle must exist, belong to this vid and be LIVE."""
        handle = b.payload
        entry = self._state.by_handle(handle, db)
        if entry is None or entry.vid != b.vid or entry.state is not RecordState.LIVE:
            return AckStatus.DELETE_REFUSED, ZERO_HANDLE
        location = self._state.delete_in(db, handle)
        work.purges.append((entry.rid, location))
        work.regions.add(entry.region_id)  # the record's own region
        return AckStatus.DELETED, handle

    # --- Gap alarms and chain reset -------------------------------------------------

    def check_gaps(self) -> int:
        """Raise GAP_TIMEOUT for every gap open longer than G, once (P2 §7.2). Returns how
        many alarms were raised."""
        now = self._pcs.now_ms()
        cutoff = now - int(self._cfg.gap_timeout_s * 1000)
        raised = 0
        with self._state.transaction() as db:
            rows = db.execute(
                "SELECT vid, seq FROM gaps WHERE alarmed = 0 AND opened_at <= ?", (cutoff,)
            ).fetchall()
            for vid, seq in rows:
                below = db.execute(
                    "SELECT rsu_id FROM chain WHERE vid = ? AND seq < ? ORDER BY seq DESC LIMIT 1",
                    (vid, seq),
                ).fetchone()
                above = db.execute(
                    "SELECT rsu_id FROM chain WHERE vid = ? AND seq > ? ORDER BY seq LIMIT 1",
                    (vid, seq),
                ).fetchone()
                rsus = [r[0] for r in (below, above) if r is not None]
                self._state.add_alarm_in(
                    db,
                    now,
                    GAP_TIMEOUT,
                    vid=vid,
                    seq=seq,
                    detail="neighbouring RSUs " + ",".join(str(r) for r in rsus),
                )
                db.execute("UPDATE gaps SET alarmed = 1 WHERE vid = ? AND seq = ?", (vid, seq))
                raised += 1
        return raised

    def reset_vehicle_chain(self, vid: bytes, next_seq: int) -> None:
        """Admin (SPEC-QUESTION 46): the vehicle's expected next seq becomes next_seq; its
        open gaps and expectations are closed; the reset is logged as an alarm."""
        if next_seq < 1:
            raise ValueError("next_seq starts at 1")
        with self._state.transaction() as db:
            db.execute(
                "INSERT OR REPLACE INTO chain_reset (vid, next_seq) VALUES (?, ?)",
                (vid, next_seq),
            )
            db.execute("DELETE FROM gaps WHERE vid = ?", (vid,))
            db.execute("DELETE FROM expectations WHERE vid = ?", (vid,))
            self._state.add_alarm_in(db, self._pcs.now_ms(), CHAIN_RESET, vid=vid, seq=next_seq)

    def refusals(self) -> list[tuple[int, str, int, bytes]]:
        """(time, kind, rsu_id, digest) of every refused envelope."""
        with self._state.reader() as db:
            rows = db.execute("SELECT time, kind, rsu_id, digest FROM refusals ORDER BY id")
            return [(r[0], r[1], r[2], r[3]) for r in rows.fetchall()]
