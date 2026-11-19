"""PCS core: insert, delete, build batch, query, consolidate and recover (SPEC Section 7).

No HTTP here. Lock order: merge lock, then build lock, then maintenance, then the state lock.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from rangesse import crypto
from rangesse.config import Config
from rangesse.crypto import IntegrityError, MasterKeys, Rng
from rangesse.dictionary import decrypt_pairs
from rangesse.encoding import (
    IndexTuple,
    Op,
    PayloadPlain,
    decode_payload,
    decode_tuple,
    encode_payload,
)
from rangesse.index import IndexMeta, IndexQueryResult, build_index, query_index, upload_index
from rangesse.pcs.state import (
    CLOSING,
    GC_INDEX,
    OPEN,
    DirEntry,
    NewRecord,
    PCSState,
    RecordState,
    Snapshot,
)
from rangesse.storage.api import StorageAPI

_MAX_PARALLEL_INDEXES = 8
_BUILD, _MERGE = "build", "merge"


class RecordRejected(ValueError):
    """A record outside the accepted ts window or with a malformed field (7.1)."""


class SnapshotExpired(Exception):
    """The query ran longer than snapshot_timeout_s, so indexes it read may have been
    deleted. No partial result is returned; the DU can retry (SPEC-QUESTION 7)."""


def crash_point(name: str) -> None:
    """Crash-injection hook for Section 12 test 8. Does nothing; tests replace it."""


@dataclass(frozen=True)
class Record:
    """DO to PCS, and PCS to DU (Section 8). As a result, ``speed`` is the clamped value."""

    vid: bytes
    ts: int
    speed: int
    data: bytes


@dataclass(frozen=True)
class MergeResult:
    """One merge of s indexes at ``level`` (7.5)."""

    level: int
    old_ids: tuple[bytes, ...]
    new: IndexMeta | None  # None when nothing survived
    cancelled: int  # INS and DEL pairs dropped; their payloads are purged
    rekeyed: int


def _now_ms() -> int:
    return int(time.time() * 1000)


class PCS:
    def __init__(
        self,
        cfg: Config,
        keys: MasterKeys,
        state: PCSState,
        store: StorageAPI,
        rng: Rng | None = None,
        clock_ms: Callable[[], int] = _now_ms,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._cfg = cfg
        self._keys = keys
        self._state = state
        self._store = store
        self._rng = Rng.from_config(cfg) if rng is None else rng
        self._clock_ms = clock_ms
        self._monotonic = monotonic
        self._merge_lock = threading.Lock()  # one merge at a time
        self._build_lock = threading.Lock()  # one build at a time
        # SPEC-QUESTION: 9  deletes, build commits and whole merges share this lock
        self._maintenance = threading.RLock()
        self._gc_lock = threading.Lock()

    # --- Insert (7.1) -----------------------------------------------------------------

    def insert(self, vid: bytes, ts: int, speed: int, data: bytes) -> bytes:
        """Returns the record's handle, which the DO keeps for delete."""
        return self.insert_many([Record(vid, ts, speed, data)])[0]

    def insert_many(self, records: Iterable[Record]) -> list[bytes]:
        """All records are accepted or none. Returns their handles, in order, once they are
        durable. A handle never reaches the CS: payloads and tuples use the storage rid."""
        now = self._clock_ms()
        new: list[NewRecord] = []
        clamped = 0
        for record in records:
            if not now - self._cfg.t_late_ms <= record.ts <= now + self._cfg.t_skew_ms:
                raise RecordRejected("ts outside the accepted window")
            a = max(0, min(self._cfg.m - 1, record.speed))
            clamped += a != record.speed
            try:
                payload = encode_payload(
                    PayloadPlain(record.vid, record.ts, a, record.data), self._cfg.p
                )
            except ValueError as exc:
                raise RecordRejected(str(exc)) from exc
            # 7.1 step 2: the handle and the storage rid are drawn independently
            new.append(NewRecord(self._rng.rid(), self._rng.rid(), a, record.ts, payload))
        self._state.add_records(new, clamped)
        self._close_full_batches()
        return [r.handle for r in new]

    def _close_full_batches(self) -> None:
        while self._state.open_count() >= self._cfg.b_max:
            self.build_batch()

    # --- Delete (7.2) -----------------------------------------------------------------

    def delete(self, handle: bytes) -> None:
        """Delete by the handle insert returned. Raises UnknownRecord or AlreadyDeleted, in
        which case nothing changes."""
        with self._maintenance:
            rid = self._state.storage_rid(handle)
            location = self._state.delete_record(handle)
            # A closing record may not be on the CS yet: build_batch purges it after commit
            if self._cfg.immediate_purge and location not in (OPEN, CLOSING) and rid is not None:
                self._store.delete_payloads([rid])
        self._close_full_batches()

    # --- Build batch (7.3) ------------------------------------------------------------

    def build_batch(self) -> IndexMeta | None:
        """Close the oldest rows of the open buffer into one index. None if it is empty.

        After a failure the closing buffer stays searchable, and the next call retries it.
        """
        with self._build_lock:
            rows = self._state.close_batch(self._cfg.b_max)
            if not rows:
                return None
            self._drop_orphans(_BUILD)  # a failed attempt's upload, never in the manifest

            # SPEC-QUESTION: 5  seal once and persist; a retry re-uploads the same bytes
            sealed = {r.seq: r.ciphertext for r in rows if r.ciphertext is not None}
            fresh = [
                (r.seq, crypto.seal_payload(self._keys.mk_pay, r.rid, r.payload, self._rng))
                for r in rows
                if r.op is Op.INS and r.payload is not None and r.ciphertext is None
            ]
            if fresh:
                self._state.store_ciphertexts(fresh)
            sealed.update(fresh)

            # SPEC-QUESTION: 23  this count and the I2 entry count together reveal the DEL count
            uploads = [(r.rid, sealed[r.seq]) for r in rows if r.op is Op.INS]
            if uploads:
                self._rng.shuffle(uploads)
                self._store.put_payloads(uploads)
            crash_point("build:after_payloads")

            tuples = [IndexTuple(r.op, r.rid, r.a, r.ts) for r in rows]
            built = build_index(tuples, self._keys.mk_idx, self._cfg, self._rng)
            self._state.add_pending_index(built.meta.index_id, _BUILD)
            upload_index(self._store, built)
            crash_point("build:after_index")

            with self._maintenance:
                ins_rids = [r.rid for r in rows if r.op is Op.INS]
                # SPEC-QUESTION: 22  payloads deleted while closing go to the GC queue
                self._state.commit_batch(built.meta, ins_rids, self._cfg.immediate_purge)
            crash_point("build:after_commit")
        self.collect_garbage()
        return built.meta

    # --- Consolidate (7.5) ------------------------------------------------------------

    def consolidate(self) -> list[MergeResult]:
        """Merge s indexes at the lowest level that has them, and repeat while any level
        does, cascading upwards. Resumes an interrupted merge first."""
        results: list[MergeResult] = []
        with self._merge_lock:
            while True:
                job = self._state.merge_job() or self._pick_merge()
                if job is None:
                    return results
                results.append(self._merge(*job))
                self.collect_garbage()

    def _pick_merge(self) -> tuple[int, list[bytes]] | None:
        by_level: dict[int, list[bytes]] = {}
        for entry in self._state.manifest():  # oldest first
            by_level.setdefault(entry.level, []).append(entry.meta.index_id)
        for level in sorted(by_level):
            if len(by_level[level]) >= self._cfg.s:
                old_ids = by_level[level][: self._cfg.s]
                self._state.start_merge(level, old_ids)
                return level, old_ids
        return None

    def _merge(self, level: int, old_ids: Sequence[bytes]) -> MergeResult:
        with self._maintenance:
            self._drop_orphans(_MERGE)

            # Steps 1 and 2: download, decrypt, drop dummies, deduplicate by (op, rid)
            tuples: dict[tuple[Op, bytes], IndexTuple] = {}
            for index_id in old_ids:
                k_enc2 = crypto.index_keys(self._keys.mk_idx, index_id).k_enc2
                for plain in decrypt_pairs(k_enc2, self._store.dump_dict(index_id, "I2")):
                    t = decode_tuple(plain)
                    if t.op is not Op.DUMMY:
                        tuples[(t.op, t.rid)] = t
            ins = {rid: t for (op, rid), t in tuples.items() if op is Op.INS}
            dels = {rid: t for (op, rid), t in tuples.items() if op is Op.DEL}
            entries = self._state.directory_entries([*ins, *dels])

            # Step 3: cancel INS and DEL pairs
            cancelled = ins.keys() & dels.keys()
            kept_ins = [t for rid, t in ins.items() if rid not in cancelled]
            for t in kept_ins:
                if t.rid not in entries:
                    raise RuntimeError("an indexed record has no directory entry")
            # Step 4: keep a DEL only while its INS, elsewhere, is still DELETE_PENDING
            kept_dels = [
                t
                for rid, t in dels.items()
                if rid not in cancelled
                and rid in entries
                and entries[rid].state is RecordState.DELETE_PENDING
            ]

            # Step 5: rekey LIVE records; DELETE_PENDING ones keep the rid their tombstone has
            # SPEC-QUESTION: 26  which payloads are fetched here shows the CS which are pending
            renames: dict[bytes, bytes] = {}
            if self._cfg.rekey_payloads:
                live = [t for t in kept_ins if entries[t.rid].state is RecordState.LIVE]
                renames = self._rekey(live, entries)
            unused = [
                new for old, (new, _) in self._state.rekey_map().items() if old not in renames
            ]

            # Step 6: one index at level L + 1 from the survivors
            survivors = [IndexTuple(t.op, renames.get(t.rid, t.rid), t.a, t.ts) for t in kept_ins]
            survivors += kept_dels
            meta = None
            if survivors:
                built = build_index(survivors, self._keys.mk_idx, self._cfg, self._rng)
                self._state.add_pending_index(built.meta.index_id, _MERGE)
                upload_index(self._store, built)
                meta = built.meta
            crash_point("merge:after_index")

            # Step 7, with step 8 queued until no snapshot needs the old data
            # SPEC-QUESTION: 6  old-rid payloads are purged in step 8, not in step 5
            self._state.commit_merge(
                level + 1,
                meta,
                old_ids,
                cancelled,
                renames,
                [t.rid for t in survivors if t.op is Op.INS],
                [*cancelled, *renames, *unused],
            )
        crash_point("merge:after_commit")
        return MergeResult(level, tuple(old_ids), meta, len(cancelled), len(renames))

    def _rekey(
        self, live: Sequence[IndexTuple], entries: dict[bytes, DirEntry]
    ) -> dict[bytes, bytes]:
        """New rid and ciphertext for each LIVE survivor, persisted before upload."""
        if not live:
            return {}
        mapping = self._state.rekey_map()
        need = [t for t in live if t.rid not in mapping]
        if need:
            wanted = [t.rid for t in need]
            self._rng.shuffle(wanted)
            found = dict(self._store.get_payloads(wanted))
            fresh: list[tuple[bytes, bytes, bytes]] = []
            for t in need:
                blob = found.get(t.rid)
                if blob is None:
                    raise IntegrityError("payload of a live record is missing")
                plain = crypto.open_payload(self._keys.mk_pay, t.rid, blob)
                header = decode_payload(plain, self._cfg.p)
                if header.a != t.a or header.ts != t.ts:
                    raise IntegrityError("payload header does not match its tuple")
                new_rid = self._rng.rid()
                fresh.append(
                    (
                        t.rid,
                        new_rid,
                        crypto.seal_payload(self._keys.mk_pay, new_rid, plain, self._rng),
                    )
                )
            # SPEC-QUESTION: 5  persisted before upload; a retry re-uploads these bytes
            self._state.add_rekey(fresh)
            mapping = self._state.rekey_map()
        uploads = [mapping[t.rid] for t in live]
        self._rng.shuffle(uploads)
        self._store.put_payloads(uploads)
        crash_point("merge:after_payloads")
        return {t.rid: mapping[t.rid][0] for t in live}

    # --- Cleanup and recovery ---------------------------------------------------------

    def _drop_orphans(self, kind: str | None) -> None:
        orphans = self._state.pending_indexes(kind)
        for index_id in orphans:
            self._store.delete_index(index_id)
        if orphans:
            self._state.remove_pending(orphans)

    def collect_garbage(self) -> int:
        """Delete old indexes, then purge payloads, once no snapshot within the timeout
        references them (7.5 step 8, SPEC-QUESTION 7). Returns the number of items done."""
        with self._gc_lock:
            due = self._state.gc_due(self._monotonic(), self._cfg.snapshot_timeout_s)
            for item in due:
                if item.kind == GC_INDEX:
                    self._store.delete_index(item.item)
                    self._state.gc_done([item.seq])
                    crash_point("gc:index_deleted")
            payloads = [item for item in due if item.kind != GC_INDEX]
            if payloads:
                crash_point("gc:before_purge")
                rids = [item.item for item in payloads]
                self._rng.shuffle(rids)
                self._store.delete_payloads(rids)
                self._state.gc_done([item.seq for item in payloads])
            return len(due)

    def recover(self) -> dict[str, int]:
        """Run once at startup, before serving. Deletes every index the manifest does not
        reference, finishes interrupted deletions, then completes an interrupted build
        (reusing its persisted ciphertexts) and an interrupted merge."""
        with self._merge_lock, self._build_lock:
            orphans = self._state.pending_indexes()
            self._drop_orphans(None)
        collected = self.collect_garbage()
        built = 0
        if self._state.has_closing():
            built = int(self.build_batch() is not None)
        merged = 0
        with self._merge_lock:
            job = self._state.merge_job()
            if job is not None:
                self._merge(*job)
                merged = 1
        collected += self.collect_garbage()
        return {"orphans": len(orphans), "collected": collected, "built": built, "merged": merged}

    # --- Query (7.4) ------------------------------------------------------------------

    def _selected(
        self, metas: Sequence[IndexMeta], t1: int | None, t2: int | None
    ) -> list[IndexMeta]:
        if self._cfg.route == "all":
            return list(metas)
        return [
            m for m in metas if (t2 is None or m.min_ts <= t2) and (t1 is None or t1 <= m.max_ts)
        ]

    def _query_indexes(
        self, metas: Sequence[IndexMeta], lo: int, hi: int, t1: int | None, t2: int | None
    ) -> list[IndexQueryResult]:
        def one(meta: IndexMeta) -> IndexQueryResult:
            return query_index(
                self._store, meta, self._keys.mk_idx, self._cfg, lo, hi, t1, t2, self._rng
            )

        if len(metas) <= 1:
            return [one(meta) for meta in metas]
        with ThreadPoolExecutor(max_workers=min(_MAX_PARALLEL_INDEXES, len(metas))) as pool:
            return list(pool.map(one, metas))

    def _expired(self, snapshot: Snapshot) -> bool:
        return self._monotonic() - snapshot.started > self._cfg.snapshot_timeout_s

    def query(self, lo: int, hi: int, t1: int | None = None, t2: int | None = None) -> list[Record]:
        """Live records with lo <= speed <= hi and t1 <= ts <= t2.

        Raises IntegrityError, or SnapshotExpired if it ran past snapshot_timeout_s.
        """
        if not 0 <= lo <= hi < self._cfg.m:
            raise ValueError("range must satisfy 0 <= lo <= hi < m")
        snapshot = self._state.acquire_snapshot(lo, hi, t1, t2, self._monotonic())
        try:
            try:
                records = self._answer(snapshot, lo, hi, t1, t2)
            except IntegrityError as exc:
                if self._expired(snapshot):
                    raise SnapshotExpired("query ran past snapshot_timeout_s") from exc
                raise
            # GC only deletes what this snapshot read once its age passes the timeout, so a
            # query that finishes within the timeout read everything before any deletion
            if self._expired(snapshot):
                raise SnapshotExpired("query ran past snapshot_timeout_s")
            return records
        finally:
            self._state.release_snapshot(snapshot.handle)

    def _answer(
        self, snapshot: Snapshot, lo: int, hi: int, t1: int | None, t2: int | None
    ) -> list[Record]:
        selected = self._selected([e.meta for e in snapshot.manifest], t1, t2)
        results = self._query_indexes(selected, lo, hi, t1, t2)

        # Combine, delete wins (step 5)
        index_ins = {t.rid: t for res in results for t in res.ins}
        buffer_ins = {r.rid: r for r in snapshot.buffer if r.op is Op.INS}
        dels = {t.rid for res in results for t in res.dels}
        dels.update(r.rid for r in snapshot.buffer if r.op is Op.DEL)
        live_index = {rid: t for rid, t in index_ins.items() if rid not in dels}

        # Fetch (step 6)
        if self._cfg.fetch_policy == "all_l2":
            wanted = list({rid for res in results for rid in res.fetched})
        else:
            wanted = list(live_index)
        found: dict[bytes, bytes | None] = {}
        if wanted:
            self._rng.shuffle(wanted)
            found = dict(self._store.get_payloads(wanted))

        # Decrypt and check (step 7)
        records: list[Record] = []
        for rid, t in live_index.items():
            blob = found.get(rid)
            if blob is None:
                # SPEC-QUESTION: 11  deleted since this query's snapshot, so not an error
                entry = self._state.directory_get(rid)
                if entry is None or entry.state is not RecordState.LIVE:
                    continue
                raise IntegrityError("payload of a live record is missing")
            plain = decode_payload(crypto.open_payload(self._keys.mk_pay, rid, blob), self._cfg.p)
            if plain.a != t.a or plain.ts != t.ts:
                raise IntegrityError("payload header does not match its tuple")
            records.append(Record(plain.vid, plain.ts, plain.a, plain.data))
        for rid, row in buffer_ins.items():
            if rid not in dels and row.payload is not None:
                plain = decode_payload(row.payload, self._cfg.p)
                records.append(Record(plain.vid, plain.ts, plain.a, plain.data))
        return records

    # --- Stats ------------------------------------------------------------------------

    def stats(self) -> dict[str, int]:
        return self._state.counts()
