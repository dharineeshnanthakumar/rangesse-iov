"""PCS core: insert, delete, build batch, query, consolidate and recover (SPEC Section 7).

No HTTP here. Lock order: merge lock, then build lock, then maintenance, then the state lock.
"""

from __future__ import annotations

import multiprocessing
import threading
import time
import weakref
from collections.abc import Callable, Collection, Iterable, Sequence
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass
from typing import Any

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
from rangesse.index import (
    BuildJob,
    BuiltIndex,
    IndexMeta,
    IndexQueryResult,
    build_index,
    query_index,
    run_build_job,
    upload_index,
)
from rangesse.pcs import batching
from rangesse.pcs.batching import RegionTimers
from rangesse.pcs.state import (
    CLOSING,
    DIRECT_REGION,
    GC_INDEX,
    OPEN,
    AlreadyDeleted,
    DirEntry,
    NewRecord,
    PCSState,
    RecordState,
    Snapshot,
    UnknownRecord,
)
from rangesse.storage.api import StorageAPI

_MAX_PARALLEL_INDEXES = 8
_BUILD, _MERGE = "build", "merge"


class RecordRejected(ValueError):
    """A record outside the accepted ts window or with a malformed field (7.1)."""


class DirectIngestDisabled(RuntimeError):
    """The Phase 1 DO insert is off unless direct_ingest is set (P2 §10)."""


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


@dataclass(frozen=True)
class _Prepared:
    """A region whose chunk is closed and payloads uploaded, waiting for its dictionaries."""

    region_id: int
    kind: str
    ins_rids: list[bytes]
    job: BuildJob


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
        # SPEC-QUESTION: 55  one build at a time per region; up to build_workers dictionary
        # builds at once, in worker processes
        self._region_locks: dict[int, threading.Lock] = {}
        self._region_locks_guard = threading.Lock()
        self._executor: ProcessPoolExecutor | None = None  # build workers, P2 §7.3
        self._executor_finalizer: weakref.finalize[Any, Any] | None = None
        self._timers = RegionTimers()
        # SPEC-QUESTION: 61  a region's last build is persisted; its Delta survives a restart
        now, now_ms = monotonic(), clock_ms()
        for region, built_ms in state.last_builds().items():
            self._timers.built(region, now - max(0, now_ms - built_ms) / 1000)
        for region in state.staging_regions():
            self._timers.staged(region, now)
        # SPEC-QUESTION: 9  deletes, build commits and whole merges share this lock
        self._maintenance: threading.RLock = threading.RLock()
        self._gc_lock = threading.Lock()

    @property
    def maintenance(self) -> threading.RLock:
        """The maintenance lock (P1 §2): Phase 2 ingest holds it while it applies deletes."""
        return self._maintenance

    @property
    def rng(self) -> Rng:
        return self._rng

    @property
    def config(self) -> Config:
        return self._cfg

    def now_ms(self) -> int:
        return self._clock_ms()

    # --- Insert (7.1) -----------------------------------------------------------------

    def insert(self, vid: bytes, ts: int, speed: int, data: bytes) -> bytes:
        """Returns the record's handle, which the DO keeps for delete."""
        return self.insert_many([Record(vid, ts, speed, data)])[0]

    def insert_many(self, records: Iterable[Record]) -> list[bytes]:
        """All records are accepted or none. Returns their handles, in order, once they are
        durable. A handle never reaches the CS: payloads and tuples use the storage rid.

        Phase 1 path: only with direct_ingest, into the reserved region (SPEC-QUESTION 48)."""
        if not self._cfg.direct_ingest:
            raise DirectIngestDisabled("the DO insert needs direct_ingest (P2 §10)")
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
            new.append(
                NewRecord(self._rng.rid(), self._rng.rid(), a, record.ts, payload, vid=record.vid)
            )
        self._state.add_records(new, clamped)
        self.staged(DIRECT_REGION)
        self._close_full_batches(DIRECT_REGION)
        return [r.handle for r in new]

    def staged(self, region_id: int) -> None:
        """Note that a region's staging buffer received a tuple (its Delta timer)."""
        self._timers.staged(region_id, self._monotonic())

    def _close_full_batches(self, region_id: int) -> None:
        """The B_max trigger (P1 7.1 step 6), through the batching rule (P2 §7.3)."""
        while self._state.open_count(region_id) >= self._cfg.b_max:
            if self.build_region(region_id) is None:
                return

    # --- Delete (7.2) -----------------------------------------------------------------

    def delete(self, handle: bytes) -> None:
        """Delete by the handle insert returned. Raises UnknownRecord or AlreadyDeleted, in
        which case nothing changes. The tombstone goes to the record's own region (P2 §9.1)."""
        with self._maintenance:
            entry = self._state.by_handle(handle)
            location = self._state.delete_record(handle)
            # A closing record may not be on the CS yet: build_batch purges it after commit
            self.after_delete(entry.rid if entry else None, location)
        if entry is not None:
            self.staged(entry.region_id)
            self._close_full_batches(entry.region_id)

    def after_delete(self, rid: bytes | None, location: str) -> None:
        """P1 7.2 step 4, once the delete is committed."""
        if self._cfg.immediate_purge and location not in (OPEN, CLOSING) and rid is not None:
            self._store.delete_payloads([rid])

    def delete_by_vid(self, vid: bytes) -> int:
        """Operator delete of every live record of one vehicle (P2 §9.1). Returns how many."""
        done = 0
        for handle in self._state.live_handles_of(vid):
            try:
                self.delete(handle)
            except (UnknownRecord, AlreadyDeleted):
                continue  # deleted meanwhile
            done += 1
        return done

    # --- Build batch (7.3, P2 §7.3) ----------------------------------------------------

    def _region_lock(self, region_id: int) -> threading.Lock:
        with self._region_locks_guard:
            return self._region_locks.setdefault(region_id, threading.Lock())

    def build_region(self, region_id: int, force: bool = False) -> IndexMeta | None:
        """Build one region's chunk if the batching rule allows it (P2 §7.3). A closing
        buffer left by a failed build is retried first: it qualified when it was closed.

        After a failure the closing buffer stays searchable, and the next call retries it.
        """
        built = self._build_regions([region_id], force)
        return built[0] if built else None

    def _build_candidates(self) -> list[int]:
        return sorted(set(self._state.closing_regions()) | set(self._state.staging_regions()))

    def build_all(self, force: bool = False) -> list[IndexMeta]:
        """One pass of the batching rule over every region (P2 §7.3), with up to
        build_workers dictionary builds at once in worker processes. The scheduler calls this
        every second; force_batch calls it with force."""
        return self._build_regions(self._build_candidates(), force)

    def _build_regions(self, regions: Sequence[int], force: bool) -> list[IndexMeta]:
        """Prepare every region in order (main process: chunk, payload sealing and upload),
        build the dictionaries (inline, or in the worker processes), then upload and commit
        each index in the same order (main process).

        Every random draw of the main process happens in region order whatever the number
        of workers, so a seeded test run gives the same bytes with 1 or n workers.
        """
        metas: list[IndexMeta] = []
        with ExitStack() as locks:
            prepared: list[_Prepared] = []
            # SPEC-QUESTION: 65  only the dictionary build runs in parallel
            for region_id in sorted(regions):  # SPEC-QUESTION: 55  lock order: region id
                locks.enter_context(self._region_lock(region_id))
                prep = self._prepare_build(region_id, force)
                if prep is not None:
                    prepared.append(prep)
            jobs = [p.job for p in prepared]
            if self._cfg.build_workers > 1 and len(jobs) > 1:
                results = list(self._build_executor().map(run_build_job, jobs))
            else:
                results = [run_build_job(job) for job in jobs]
            for prep, built in zip(prepared, results, strict=True):
                metas.append(self._finish_build(prep, built))
        if metas:
            self.collect_garbage()
        return metas

    def _build_executor(self) -> ProcessPoolExecutor:
        """The worker processes, started on first use. forkserver, not fork: the PCS runs
        threads (scheduler, HTTP), and forking a threaded process is unsafe."""
        with self._region_locks_guard:
            if self._executor is None:
                self._executor = ProcessPoolExecutor(
                    max_workers=self._cfg.build_workers,
                    mp_context=multiprocessing.get_context("forkserver"),
                )
                self._executor_finalizer = weakref.finalize(
                    self, self._executor.shutdown, wait=False, cancel_futures=True
                )
            return self._executor

    def close(self) -> None:
        """Stop the build worker processes, if any were started."""
        with self._region_locks_guard:
            if self._executor is not None:
                self._executor.shutdown(wait=True)
                self._executor = None

    def _new_job(self, tuples: Sequence[IndexTuple]) -> BuildJob:
        index_id = self._rng.index_id()
        keys = crypto.index_keys(self._keys.mk_idx, index_id)
        return BuildJob(tuple(tuples), index_id, keys, self._cfg, self._rng.child_seed())

    def _prepare_build(self, region_id: int, force: bool) -> _Prepared | None:
        """7.3 steps 1 to 3 for one region, with its lock held: choose and close the chunk,
        seal and upload its payloads, and draw the index_id."""
        if region_id in self._state.closing_regions():
            rows = self._state.close_batch(region_id, 0)
        else:
            vids = self._state.staged_vids(region_id)
            now = self._monotonic()
            passed = self._timers.delta_passed(region_id, now, self._cfg.delta_s)
            decision = batching.decide(vids, self._cfg, passed, force)
            self._state.staging_overflow(region_id, decision.overflow, self._clock_ms())
            if decision.chunk is None:
                return None
            rows = self._state.close_batch(region_id, decision.chunk)
        if not rows:
            return None
        kind = f"{_BUILD}:{region_id}"
        self._drop_orphans(kind)  # a failed attempt's upload, never in the manifest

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
        ins_rids = [r.rid for r in rows if r.op is Op.INS]
        return _Prepared(region_id, kind, ins_rids, self._new_job(tuples))

    def _finish_build(self, prep: _Prepared, built: BuiltIndex | None) -> IndexMeta:
        """7.3 steps 4 and 5: upload the dictionaries and commit, in the main process."""
        job = prep.job
        while built is None:  # a label collision: a new index_id, built here (6.3)
            job = self._new_job(job.tuples)
            built = run_build_job(job)
        self._state.add_pending_index(built.meta.index_id, prep.kind)
        upload_index(self._store, built)
        crash_point("build:after_index")

        with self._maintenance:
            # SPEC-QUESTION: 22  payloads deleted while closing go to the GC queue
            self._state.commit_batch(
                built.meta,
                prep.region_id,
                prep.ins_rids,
                self._cfg.immediate_purge,
                self._clock_ms(),
            )
        self._timers.built(prep.region_id, self._monotonic())
        crash_point("build:after_commit")
        return built.meta

    def build_batch(self) -> IndexMeta | None:
        """Phase 1 force_batch: build every region whose chunk qualifies, now. Returns the
        first index built, or None."""
        built = self.build_all(force=True)
        return built[0] if built else None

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
                result = self._merge(*job)
                results.append(result)
                self.collect_garbage()

    def _pick_merge(self) -> tuple[int, list[bytes]] | None:
        """s indexes of one region at one level (P2 §7.4: merges never mix regions)."""
        groups: dict[tuple[int, int], list[bytes]] = {}
        for entry in self._state.manifest():  # oldest first
            groups.setdefault((entry.level, entry.region_id), []).append(entry.meta.index_id)
        for level, region in sorted(groups):
            ids = groups[(level, region)]
            if len(ids) >= self._cfg.s:
                old_ids = ids[: self._cfg.s]
                self._state.start_merge(level, old_ids)
                return level, old_ids
        return None

    def _merge(self, level: int, old_ids: Sequence[bytes]) -> MergeResult:
        regions = {e.region_id for e in self._state.manifest() if e.meta.index_id in old_ids}
        if len(regions) != 1:  # P2 §12: merges never mix region_ids
            raise RuntimeError("a merge must take indexes of exactly one region")
        (region_id,) = regions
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

            for rid in ins:
                if rid not in entries:
                    raise RuntimeError("an indexed record has no directory entry")

            def survivors_of(cancelled: set[bytes]) -> tuple[list[IndexTuple], list[IndexTuple]]:
                """Steps 3 and 4 for a given cancel set: the INS kept, and each DEL kept
                while its record is still DELETE_PENDING."""
                kept_ins = [t for rid, t in ins.items() if rid not in cancelled]
                kept_dels = [
                    t
                    for rid, t in dels.items()
                    if rid not in cancelled
                    and rid in entries
                    and entries[rid].state is RecordState.DELETE_PENDING
                ]
                return kept_ins, kept_dels

            # Step 3: cancel INS and DEL pairs
            cancelled = set(ins.keys() & dels.keys())
            kept_ins, kept_dels = survivors_of(cancelled)
            # SPEC-QUESTION: 59  cancellation is optional (P2 §7.4): if the survivors would not
            # qualify, cancel nothing, so the merged index still qualifies and the merge looks
            # like any other. Delete-wins hides the kept pairs. Nothing surviving at all is the
            # Phase 1 case of P1 7.5 step 6: no index, so nothing on the cloud to qualify.
            survivors = kept_ins + kept_dels
            survivor_vids = [entries[t.rid].vid for t in survivors]
            if survivors and not batching.qualifies(
                survivor_vids, self._cfg.n_min, self._cfg.k_min
            ):
                cancelled = set()
                kept_ins, kept_dels = survivors_of(cancelled)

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
                region_id,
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
        with self._merge_lock:
            orphans = self._state.pending_indexes()
            self._drop_orphans(None)
        collected = self.collect_garbage()
        built = 0
        for region in self._state.closing_regions():
            built += int(self.build_region(region) is not None)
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
        return [Record(p.vid, p.ts, p.a, p.data) for _, p in self.live(snapshot, lo, hi, t1, t2)]

    def live(
        self,
        snapshot: Snapshot,
        lo: int,
        hi: int,
        t1: int | None,
        t2: int | None,
        regions: Collection[int] | None = None,
        extra_dels: Collection[bytes] = (),
    ) -> list[tuple[bytes, PayloadPlain]]:
        """P1 7.4 steps 2 to 7 on a snapshot: (storage rid, payload) of each live record.

        P2 §8: ``regions`` limits the indexes to those regions before P1 routing (step 5);
        ``extra_dels`` are rids removed by unsent DELETEs (step 7.3), delete-wins like
        tombstones. Raises IntegrityError.
        """
        manifest = snapshot.manifest
        if regions is not None:
            in_regions = set(regions)
            manifest = tuple(e for e in manifest if e.region_id in in_regions)
        selected = self._selected([e.meta for e in manifest], t1, t2)
        results = self._query_indexes(selected, lo, hi, t1, t2)

        # Combine, delete wins (step 5)
        index_ins = {t.rid: t for res in results for t in res.ins}
        buffer_ins = {r.rid: r for r in snapshot.buffer if r.op is Op.INS}
        dels = {t.rid for res in results for t in res.dels}
        dels.update(r.rid for r in snapshot.buffer if r.op is Op.DEL)
        dels.update(extra_dels)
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
        records: list[tuple[bytes, PayloadPlain]] = []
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
            records.append((rid, plain))
        for rid, row in buffer_ins.items():
            if rid not in dels and row.payload is not None:
                records.append((rid, decode_payload(row.payload, self._cfg.p)))
        return records

    def snapshot(self, lo: int, hi: int, t1: int | None, t2: int | None, **kw: Any) -> Snapshot:
        """acquire_snapshot with this PCS's clock; release with release_snapshot."""
        return self._state.acquire_snapshot(lo, hi, t1, t2, self._monotonic(), **kw)

    def release_snapshot(self, snapshot: Snapshot) -> None:
        self._state.release_snapshot(snapshot.handle)

    def expired(self, snapshot: Snapshot) -> bool:
        return self._expired(snapshot)

    # --- Stats ------------------------------------------------------------------------

    def stats(self) -> dict[str, int]:
        return self._state.counts()
