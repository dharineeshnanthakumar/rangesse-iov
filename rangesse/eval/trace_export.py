"""Trace export: the CS's view as attack input, and ground truth for scoring (spec 8, 10, 12).

Run: python -m rangesse.eval.trace_export --out traces/run1 [--records 2000] [--batches 8]
     [--queries 200] [--workload uniform|realistic|fixed:R] [--deletes 50] [--rekey]
     [--i1-mode local|remote] [--route all|scoped] [--seed N]

It drives a PCS in-process, one operation at a time, with the CS's trace switched on, and
writes two folders that must never be merged:

- ``OUT/adversary/``: ``cs_trace.jsonl`` (the CS's own trace) and ``adversary_view.json``,
  built from that trace alone, grouped per query.
- ``OUT/ground_truth/ground_truth.json``: the plaintext query ranges and each storage rid's
  (speed, ts) over time, including rid changes from rekeying. For scoring only.

docs/TRACE_FORMAT.md documents both formats. No attack is implemented here.
"""

from __future__ import annotations

import argparse
import bisect
import dataclasses
import json
import os
import shutil
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from rangesse import crypto, envelope
from rangesse.config import Config, phase1
from rangesse.crypto import MasterKeys
from rangesse.datagen.speeds import Dataset, generate
from rangesse.eval import workloads
from rangesse.eval.workloads import Query, Workload
from rangesse.pcs.core import PCS, Record
from rangesse.pcs.state import PCSState, RecordState
from rangesse.rsu.trace import read_trace as read_rsu_trace
from rangesse.storage.memory import MemoryStorage
from rangesse.storage.trace import TracedStorage, TraceWriter, read_trace

ADVERSARY_FORMAT = "rangesse-adversary-view/1"
GROUND_TRUTH_FORMAT = "rangesse-ground-truth/1"
SEGMENTATION_NOTE = (
    "Calls are grouped per query, assuming the attacker can tell where one query ends and the "
    "next begins (the standard assumption in the attack literature). The grouping comes from "
    "the order of operations, not from anything the CS stores. A query that made no call to "
    "the CS (every index skipped in local mode, or no index in its time window with scoped "
    "routing) is invisible and absent."
)
PUBLIC_PARAMETERS = (
    "m",
    "h",
    "x",
    "s",
    "l_lbl",
    "i1_mode",
    "route",
    "fetch_policy",
    "rekey_payloads",
)


class Recorder:
    """Runs operations on a PCS one at a time and keeps the ground truth.

    Each storage rid gets an interval: valid from the moment the PCS assigned it (insert, or
    the commit of a rekeying merge) until it is replaced or removed. The CS first sees a rid
    when its batch is uploaded, which is later than ``valid_from``.
    """

    def __init__(self, pcs: PCS, state: PCSState, clock: Callable[[], float] = time.time) -> None:
        self._pcs = pcs
        self._state = state
        self._clock = clock
        self._current: dict[bytes, bytes] = {}  # handle -> storage rid
        self._open: dict[bytes, dict[str, Any]] = {}  # storage rid -> its interval
        self.intervals: list[dict[str, Any]] = []
        self.queries: list[dict[str, Any]] = []

    def _sync(self) -> None:
        now = self._clock()
        snapshot = self._state.directory_snapshot()
        for handle, (rid, a, ts, state) in snapshot.items():
            previous = self._current.get(handle)
            if previous != rid:
                interval: dict[str, Any] = {
                    "rid": rid.hex(),
                    "speed": a,
                    "ts": ts,
                    "valid_from": now,
                    "valid_to": None,
                    "cause": "insert" if previous is None else "rekey",
                    "replaces": None if previous is None else previous.hex(),
                    "replaced_by": None,
                    "deleted_at": None,
                    "end": None,
                }
                if previous is not None:
                    old = self._open.pop(previous)
                    old.update(valid_to=now, replaced_by=rid.hex(), end="rekeyed")
                self._open[rid] = interval
                self.intervals.append(interval)
            if state is RecordState.DELETE_PENDING and self._open[rid]["deleted_at"] is None:
                self._open[rid]["deleted_at"] = now
        for handle in set(self._current) - set(snapshot):
            gone = self._open.pop(self._current[handle])
            gone.update(valid_to=now, end="removed")
            if gone["deleted_at"] is None:
                gone["deleted_at"] = now  # deleted while still in the open buffer
        self._current = {handle: entry[0] for handle, entry in snapshot.items()}

    def insert_many(self, records: Sequence[Record]) -> list[bytes]:
        handles = self._pcs.insert_many(records)
        self._sync()
        return handles

    def delete(self, handle: bytes) -> None:
        self._pcs.delete(handle)
        self._sync()

    def build_batch(self) -> None:
        self._pcs.build_batch()
        self._sync()

    def consolidate(self) -> None:
        self._pcs.consolidate()
        self._sync()

    def query(self, q: Query) -> list[Record]:
        start = self._clock()
        result = self._pcs.query(q.lo, q.hi, q.t1, q.t2)
        end = self._clock()
        self.queries.append(
            {
                "lo": q.lo,
                "hi": q.hi,
                "t1": q.t1,
                "t2": q.t2,
                "start": start,
                "end": end,
                "results": len(result),
            }
        )
        return result


def adversary_view(
    trace: Sequence[dict[str, Any]], segments: Sequence[tuple[float, float]], public: dict[str, Any]
) -> tuple[dict[str, Any], list[int | None]]:
    """Group the CS trace per query. segments: each query's (start, end) on the trace's clock,
    in order. Returns the view, and for each segment its query number in the view (None when
    the query made no call). Nothing but the trace and the segment boundaries is used."""
    starts = [s for s, _ in segments]
    groups: dict[int, list[dict[str, Any]]] = {}
    events: list[dict[str, Any]] = []
    for record in trace:
        i = bisect.bisect_right(starts, record["time"]) - 1
        if i >= 0 and record["time"] <= segments[i][1]:
            groups.setdefault(i, []).append(record)
        else:
            events.append(_event(record))
    queries: list[dict[str, Any]] = []
    mapping: list[int | None] = [None] * len(segments)
    for i in sorted(groups):
        calls = groups[i]
        mapping[i] = len(queries)
        searches = [c for c in calls if c["call"] == "search"]
        fetches = [c for c in calls if c["call"] == "get_payloads"]
        queries.append(
            {
                "query": len(queries),
                "time": calls[0]["time"],
                "index_ids": list(dict.fromkeys(c["index_id"] for c in searches)),
                "searches": [
                    {
                        "index_id": c["index_id"],
                        "name": c["name"],
                        "token": c["token"],
                        "response_count": c["sizes"]["resp_count"],
                    }
                    for c in searches
                ],
                "fetched_rids": [rid for c in fetches for rid in c["rids"] or []],
                "missing_rids": [rid for c in fetches for rid in c["missing"] or []],
            }
        )
    view = {
        "format": ADVERSARY_FORMAT,
        "segmentation": SEGMENTATION_NOTE,
        "public_parameters": public,
        "trace_records": len(trace),
        "queries": queries,
        "events": events,
    }
    return view, mapping


def _event(record: dict[str, Any]) -> dict[str, Any]:
    """A call outside any query: uploads, consolidation downloads, deletions, cleanup."""
    sizes = record["sizes"]
    return {
        "time": record["time"],
        "call": record["call"],
        "index_id": record["index_id"],
        "name": record["name"],
        "rids": record["rids"],
        "missing_rids": record["missing"],
        "count": sizes["req_count"] or sizes["resp_count"],
        "bytes": sizes["req_bytes"] or sizes["resp_bytes"],
    }


def write(out: Path, adversary: dict[str, Any], ground_truth: dict[str, Any]) -> tuple[Path, Path]:
    """Two folders, never one file: OUT/adversary/ and OUT/ground_truth/."""
    adversary_dir, truth_dir = out / "adversary", out / "ground_truth"
    adversary_dir.mkdir(parents=True, exist_ok=True)
    truth_dir.mkdir(parents=True, exist_ok=True)
    adversary_path = adversary_dir / "adversary_view.json"
    truth_path = truth_dir / "ground_truth.json"
    adversary_path.write_text(json.dumps(adversary, indent=1) + "\n")
    truth_path.write_text(json.dumps(ground_truth, indent=1) + "\n")
    return adversary_path, truth_path


TRACE_MODES = ("real", "leakage_only")
LIMIT_THRESHOLDS = (50, 100, 110, 120)  # urban limit, highway limit, and the original two


def workload_from(spec: str, count: int, seed: int, m: int) -> Workload:
    if spec == "uniform":
        return workloads.uniform(count, m, seed=seed)
    if spec == "realistic":
        return workloads.realistic(count, m, seed=seed)
    if spec == "realistic_limits":
        # SPEC-QUESTION: 91  "speed >= limit" threshold queries for both road types
        return workloads.realistic(count, m, thresholds=LIMIT_THRESHOLDS, seed=seed)
    if spec.startswith("fixed:"):
        return workloads.fixed_width(int(spec.split(":", 1)[1]), count, m, seed=seed)
    raise ValueError(f"unknown workload {spec!r}: uniform, realistic or fixed:R")


def run(
    out: Path,
    cfg: Config,
    data: Dataset,
    workload: Workload,
    batches: int,
    deletes: int,
    seed: int,
) -> tuple[Path, Path]:
    """Ingest in batches with queries spread between them, delete some records halfway, and
    consolidate after every batch, as the scheduler would. Then export both views."""
    adversary_dir = out / "adversary"
    adversary_dir.mkdir(parents=True, exist_ok=True)
    trace_path = adversary_dir / "cs_trace.jsonl"
    trace_path.unlink(missing_ok=True)
    writer = TraceWriter(trace_path)
    state = PCSState(":memory:")
    end_ms = int(data.ts.max()) + 60_000 if len(data) else 0
    pcs = PCS(
        cfg,
        MasterKeys.generate(),
        state,
        TracedStorage(MemoryStorage(), writer),
        clock_ms=lambda: end_ms,
    )
    recorder = Recorder(pcs, state)
    gen = np.random.default_rng(seed)
    handles: list[bytes] = []
    edges = [round(i * len(data) / batches) for i in range(batches + 1)]
    per_batch = [round(i * len(workload.queries) / batches) for i in range(batches + 1)]
    for b in range(batches):
        handles += recorder.insert_many(data.records(edges[b], edges[b + 1]))
        if b == batches // 2 and deletes:
            for i in gen.choice(len(handles), size=min(deletes, len(handles)), replace=False):
                recorder.delete(handles[int(i)])
        recorder.build_batch()
        recorder.consolidate()
        for q in workload.queries[per_batch[b] : per_batch[b + 1]]:
            recorder.query(q)
    writer.close()
    state.close()

    public = {k: v for k, v in dataclasses.asdict(cfg).items() if k in PUBLIC_PARAMETERS}
    segments = [(q["start"], q["end"]) for q in recorder.queries]
    adversary, mapping = adversary_view(read_trace(trace_path), segments, public)
    for asked, view_id in zip(recorder.queries, mapping, strict=True):
        asked["adversary_query"] = view_id
    ground_truth = {
        "format": GROUND_TRUTH_FORMAT,
        "warning": "Scoring only. Never give this file to an attack or merge it with the "
        "adversary view.",
        "queries": recorder.queries,
        "records": recorder.intervals,
        "dataset": data.meta(),
        "workload": workload.meta(),
        "config": dataclasses.asdict(cfg),
        "run": {"batches": batches, "deletes": deletes, "seed": seed},
    }
    return write(out, adversary, ground_truth)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="export a CS trace for attack evaluation")
    parser.add_argument("--out", required=True)
    parser.add_argument("--records", type=int, default=2000)
    parser.add_argument("--batches", type=int, default=8)
    parser.add_argument("--queries", type=int, default=200)
    parser.add_argument(
        "--workload",
        help="uniform, realistic or fixed:R (default: uniform; with --phase2, two uniform "
        "random values per query)",
    )
    parser.add_argument("--deletes", type=int, default=50)
    parser.add_argument("--rekey", action="store_true", help="rekey_payloads on")
    parser.add_argument("--i1-mode", choices=("local", "remote"), default="local")
    parser.add_argument("--route", choices=("all", "scoped"), default="all")
    parser.add_argument("--skew", type=float, default=0.0)
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument(
        "--phase2",
        action="store_true",
        help="simulate Phase 2 (vehicles, RSUs, location queries) and export per-RSU and "
        "cloud views; uses --queries, --seed, --i1-mode, --route and the options below",
    )
    parser.add_argument("--seconds", type=float, default=600.0, help="--phase2: run length")
    parser.add_argument("--vehicles", type=int, default=10, help="--phase2: fleet size")
    parser.add_argument("--grid", type=int, default=3, help="--phase2: RSU grid side")
    parser.add_argument(
        "--no-past-windows",
        action="store_true",
        help="--phase2: every query's window reaches the present (A1 upper bound)",
    )
    args = parser.parse_args(argv)
    if args.phase2:
        from rangesse.sim.simulation import SimSettings

        p2cfg = Config(i1_mode=args.i1_mode, route=args.route, n_min=8, k_min=3, b_max=64)
        settings = SimSettings(
            rows=args.grid, cols=args.grid, vehicles=args.vehicles, seed=args.seed
        )
        p2_workload = (
            None
            if args.workload is None
            else workload_from(args.workload, args.queries, args.seed + 1, p2cfg.m)
        )
        paths = run_phase2(
            Path(args.out),
            p2cfg,
            settings,
            args.seconds,
            args.queries,
            args.seed,
            p2_workload,
            past_windows=not args.no_past_windows,
        )
        for name, path in paths.items():
            print(f"{name}: {path}")
        return 0
    cfg = phase1(i1_mode=args.i1_mode, route=args.route, rekey_payloads=args.rekey)
    data = generate(args.records, seed=args.seed, skew=args.skew)
    workload = workload_from(args.workload or "uniform", args.queries, args.seed + 1, cfg.m)
    adversary, truth = run(
        Path(args.out), cfg, data, workload, args.batches, args.deletes, args.seed
    )
    print(f"adversary view: {adversary}\nground truth:   {truth}  (scoring only)")
    return 0


# --- Phase 2 (P2 §11): per-RSU and cloud adversary views, kept apart -------------------------

RSU_ADVERSARY_FORMAT = "rangesse-rsu-adversary-view/1"
GROUND_TRUTH_FORMAT_P2 = "rangesse-ground-truth/2"
NO_COLLUSION_NOTE = (
    "Phase 2 assumes no collusion: an RSU's view and the cloud's view are separate adversaries. "
    "Never merge files from adversary/cloud and adversary/rsu_* (or from two RSUs), except in "
    "an experiment explicitly labelled as a collusion experiment."
)


def rsu_adversary_view(rsu_id: int, trace: Sequence[dict[str, Any]], cfg: Config) -> dict[str, Any]:
    """One RSU's view, from its own trace alone (P2 §11): every event it logged, plus counts."""
    events = [dict(record) for record in trace]
    count = {
        e: sum(1 for r in trace if r["event"] == e) for e in sorted({r["event"] for r in trace})
    }
    return {
        "format": RSU_ADVERSARY_FORMAT,
        "rsu_id": rsu_id,
        "collusion": NO_COLLUSION_NOTE,
        "public_parameters": {
            "flush_interval_s": cfg.flush_interval_s,
            "n_flush": cfg.n_flush,
            "flush_timeout_s": cfg.flush_timeout_s,
            "ack_retention_s": cfg.ack_retention_s,
            "w_env": 1232,
            "ack_bytes": 93,
        },
        "trace_records": len(trace),
        "event_counts": count,
        "events": events,
    }


class P2Recorder(Recorder):
    """Recorder for a simulated Phase 2 run: rid intervals with each record's vid, seq,
    forwarding rsu_id and region_id; each index's region, rids and lifetime; each query's
    point.

    An index can be built and merged away within one simulation step, so each index's rids
    are captured right after the commit that creates it (SPEC-QUESTION 69). The capture wraps
    this run's PCSState object only; the scheme's code is unchanged.

    Incremental sync (the default): rather than reading the whole directory after every
    simulation step, which made long runs quadratic, the recorder puts TEMP triggers on the
    state's connection (the only one that writes it) that note the handle of every directory
    row inserted, updated or deleted, and each sync reads only those rows. Rows are handled in
    handle order, as a full scan returns them, so the ground truth is the same as with
    ``incremental=False`` (the full scan, kept as the reference; tested)."""

    def __init__(self, sim: Any, replica: int = 0, incremental: bool = True) -> None:
        r = sim.replicas[replica]
        super().__init__(r.pcs, r.state, clock=lambda: sim.clock.seconds() + _T0(sim))
        self._sim = sim
        self.indexes: dict[str, dict[str, Any]] = {}
        self._open_indexes: set[str] = set()  # captured and not yet gone
        self._incremental = incremental
        self._started = False
        state = r.state
        if incremental:
            with state.reader() as db:
                db.executescript(_CHANGE_TRIGGERS)
        for name in ("commit_batch", "commit_merge"):
            original = getattr(state, name)

            def wrapped(*args: Any, _original: Any = original, **kwargs: Any) -> Any:
                result = _original(*args, **kwargs)
                self._capture_indexes()
                return result

            setattr(state, name, wrapped)

    def _capture_indexes(self) -> None:
        """Every index in the manifest not seen before, with the rids it holds now."""
        now = self._clock()
        for e in self._state.manifest():
            key = e.meta.index_id.hex()
            if key in self.indexes:
                continue
            with self._state.reader() as db:
                rids = [
                    bytes(r[0]).hex()
                    for r in db.execute("SELECT rid FROM directory WHERE location = ?", (key,))
                ]
            self.indexes[key] = {
                "index_id": key,
                "region_id": e.region_id,
                "level": e.level,
                "n": e.meta.n,
                "rids": sorted(rids),
                "first_seen": now,
                "gone": None,
            }
            self._open_indexes.add(key)

    def _sync(self) -> None:
        if not self._incremental or not self._started:
            self._started = True
            super()._sync()  # the full scan; also the incremental recorder's first look
            if self._incremental:
                with self._state.reader() as db:
                    db.execute("DELETE FROM temp.recorder_changes")
            return
        now = self._clock()
        with self._state.reader() as db:
            handles = sorted(
                {bytes(r[0]) for r in db.execute("SELECT handle FROM temp.recorder_changes")}
            )
            db.execute("DELETE FROM temp.recorder_changes")
            rows = {
                h: db.execute(
                    "SELECT rid, a, ts, state FROM directory WHERE handle = ?", (h,)
                ).fetchone()
                for h in handles
            }
        for handle in handles:  # the full scan's loop, over the changed rows only
            row = rows[handle]
            if row is None:
                continue
            rid, a, ts, state = bytes(row[0]), row[1], row[2], RecordState(row[3])
            previous = self._current.get(handle)
            if previous != rid:
                interval: dict[str, Any] = {
                    "rid": rid.hex(),
                    "speed": a,
                    "ts": ts,
                    "valid_from": now,
                    "valid_to": None,
                    "cause": "insert" if previous is None else "rekey",
                    "replaces": None if previous is None else previous.hex(),
                    "replaced_by": None,
                    "deleted_at": None,
                    "end": None,
                }
                if previous is not None:
                    old = self._open.pop(previous)
                    old.update(valid_to=now, replaced_by=rid.hex(), end="rekeyed")
                self._open[rid] = interval
                self.intervals.append(interval)
            if state is RecordState.DELETE_PENDING and self._open[rid]["deleted_at"] is None:
                self._open[rid]["deleted_at"] = now
        for handle in handles:  # rows gone from the directory
            if rows[handle] is None and handle in self._current:
                gone = self._open.pop(self._current[handle])
                gone.update(valid_to=now, end="removed")
                if gone["deleted_at"] is None:
                    gone["deleted_at"] = now
        for handle in handles:
            row = rows[handle]
            if row is None:
                self._current.pop(handle, None)
            else:
                self._current[handle] = bytes(row[0])

    def sync(self) -> None:
        before = len(self.intervals)
        self._sync()
        for interval in self.intervals[before:]:
            if interval["cause"] != "insert":
                continue
            with self._state.reader() as db:
                row = db.execute(
                    "SELECT vid, seq, rsu_id, region_id FROM directory WHERE rid = ?",
                    (bytes.fromhex(interval["rid"]),),
                ).fetchone()
            if row is not None:
                interval.update(
                    vid=bytes(row[0]).hex(), seq=row[1], rsu_id=row[2], region_id=row[3]
                )
        now = self._clock()
        self._capture_indexes()
        live = {e.meta.index_id.hex() for e in self._state.manifest()}
        for key in sorted(self._open_indexes - live):
            self.indexes[key]["gone"] = now
            self._open_indexes.discard(key)


# The incremental recorder's change log: TEMP objects on the PCS state's own connection, so
# they see every write to the directory and are gone when the connection closes
_CHANGE_TRIGGERS = """
CREATE TEMP TABLE IF NOT EXISTS recorder_changes (handle BLOB NOT NULL);
CREATE TEMP TRIGGER IF NOT EXISTS recorder_insert AFTER INSERT ON main.directory
BEGIN INSERT INTO recorder_changes VALUES (NEW.handle); END;
CREATE TEMP TRIGGER IF NOT EXISTS recorder_update AFTER UPDATE OF rid, a, ts, state
ON main.directory BEGIN INSERT INTO recorder_changes VALUES (NEW.handle); END;
CREATE TEMP TRIGGER IF NOT EXISTS recorder_delete AFTER DELETE ON main.directory
BEGIN INSERT INTO recorder_changes VALUES (OLD.handle); END;
"""


def _T0(sim: Any) -> float:
    return float(sim.settings.start_ms) / 1000


@dataclass(frozen=True)
class Stream:
    """One query stream over a shared simulation (SPEC-QUESTION 75, 92): its own speed ranges,
    fetch policy and windows; every stream shares the queries' points, radii and times."""

    name: str
    workload: Workload | None = None  # None: two uniform random values per query
    fetch_policy: str | None = None  # None: the configuration's
    past_windows: bool = True
    route: str | None = None  # None: the configuration's (A1's scoped variant, #73)

    def config(self, cfg: Config) -> Config:
        """The configuration this stream's queries run under."""
        return dataclasses.replace(
            cfg,
            fetch_policy=self.fetch_policy or cfg.fetch_policy,  # type: ignore[arg-type]
            route=self.route or cfg.route,  # type: ignore[arg-type]
        )


def run_phase2(
    out: Path,
    cfg: Config,
    settings: Any,
    seconds: float,
    queries: int,
    seed: int,
    workload: Workload | None = None,
    past_windows: bool = True,
    streams: Sequence[Stream] | None = None,
    variants: Sequence[Config] | None = None,
    slots: tuple[int, int] | None = None,
    mode: str = "real",
) -> dict[str, Path]:
    """Simulate vehicles driving through a grid (rangesse.sim), with location queries spread
    over the run, and export: OUT/adversary/cloud/ (the cloud's trace and view),
    OUT/adversary/rsu_<id>/ (each RSU's trace and view, from that trace alone), and
    OUT/ground_truth/ground_truth.json. Nothing here merges two adversaries' files.

    Each query's speed range is the next query of ``workload`` (SPEC-QUESTION 68), or, with no
    workload, two uniform random values. Its point, radius, time and window are random either
    way. The workload is named in the ground truth only, never in an adversary view.

    ``past_windows=False`` gives every query a window reaching the present (a workload option
    for A1's "no past windows" upper bound, SPEC-QUESTION 83); the random draws are the same,
    so the run differs from the default only in its windows.

    With ``streams``, one simulation serves several query streams (SPEC-QUESTION 92): each
    stream's queries are asked at the same instants and points, with its own ranges, fetch
    policy and windows, and each stream is exported to OUT/<stream name>/ as above. A stream's
    views leave out every other stream's queries, as if they had not been asked.

    With ``variants`` (configurations differing in n_min and k_min), one simulation feeds a
    PCS per variant (SPEC-QUESTION 94, the shared A3 run): the vehicles and RSUs run once, and
    each variant's streams are exported to OUT/nk<n_min>_<k_min>/<stream name>/. ``cfg`` then
    gives only the query parameters (m, fresh window). ``slots`` = (first, total) places this
    run's queries among the instants of a larger shared run, so that a variant run alone gives
    the same trace as in the shared run (for the equivalence test).

    ``mode="leakage_only"`` (SPEC-QUESTION 94) runs the whole simulation and export inside
    crypto.leakage_only(): the same code paths and random draws, with HPKE, Ed25519 and
    AES-GCM replaced by plaintext stand-ins of the same sizes. The adversary views and ground
    truth are the same as the real system's (tests/test_trace_equivalence.py); the ground
    truth records the mode. The default is the real primitives."""
    if mode not in TRACE_MODES:
        raise ValueError(f"mode must be one of {TRACE_MODES}")
    if streams is None:
        if workload is not None:
            queries = len(workload.queries)
        streams = [Stream("", workload, None, past_windows)]
    out.mkdir(parents=True, exist_ok=True)
    work = scratch_dir()  # SQLite, on tmpfs
    raw = Path(tempfile.mkdtemp(prefix=".raw-", dir=out))  # raw traces, on disk
    try:
        with crypto.leakage_only() if mode == "leakage_only" else nullcontext():
            return _run_phase2(
                out, work, raw, cfg, settings, seconds, queries, seed, streams, variants, slots,
                mode,
            )  # fmt: skip
    finally:
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(raw, ignore_errors=True)


def scratch_dir() -> Path:
    """A fresh folder for a simulation's SQLite files: on tmpfs (/dev/shm) where there is
    one, so that the RSU and PCS stores' per-commit fsyncs cost nothing. The raw traces, which
    grow with the queries, go to a scratch folder on disk under the output instead. Both are
    removed after the export; nothing in them is kept."""
    shm = Path("/dev/shm")  # noqa: S108 - mkdtemp below makes a private (0700), unique folder
    base = shm if shm.is_dir() and os.access(shm, os.W_OK) else None
    return Path(tempfile.mkdtemp(prefix="rangesse-sim-", dir=base))


def variant_label(cfg: Config) -> str:
    """A variant's folder name: its batching parameters."""
    return f"nk{cfg.n_min}_{cfg.k_min}"


@contextmanager
def _one_index_at_a_time() -> Iterator[None]:
    """Run each query's index searches one after another, in index order, so that the order
    of the searches in the cloud's trace is reproducible (a seeded test run gives the same
    trace twice; SPEC-QUESTION 94). The searches are the same either way; only their order
    in the trace could vary between runs when threads interleave them."""
    from rangesse.pcs import core

    old = core._MAX_PARALLEL_INDEXES
    core._MAX_PARALLEL_INDEXES = 1
    try:
        yield
    finally:
        core._MAX_PARALLEL_INDEXES = old


# Each query of each (variant, stream) gets its own instant within the simulation step, so no
# two of them share a time, and the simulation clock is put back afterwards: queries never move
# the clock, so a stream's queries happen at the same instants whatever other streams run.
SLOT_S = 0.001


def _run_phase2(
    out: Path,
    work: Path,
    raw: Path,
    cfg: Config,
    settings: Any,
    seconds: float,
    queries: int,
    seed: int,
    streams: Sequence[Stream],
    variants: Sequence[Config] | None,
    slots: tuple[int, int] | None,
    mode: str,
) -> dict[str, Path]:
    from rangesse.crypto import MasterKeys
    from rangesse.pcs.core import PCS
    from rangesse.pcs.query import LocationQuery
    from rangesse.sim.simulation import Simulation  # the simulation imports the PCS stack

    single = len(streams) == 1 and streams[0].name == ""
    configs = list(variants) if variants is not None else [cfg]
    labels = [variant_label(c) for c in configs]
    if len(set(labels)) != len(labels):
        raise ValueError("variants must differ in (n_min, k_min)")
    first_slot, total_slots = slots or (0, len(configs) * len(streams))
    holder: dict[str, Any] = {}

    def clock() -> float:
        return float(holder["sim"].clock.seconds() + _T0(holder["sim"]))

    trace_paths = [raw / f"cs_trace{i}.jsonl" for i in range(len(configs))]
    writers = [TraceWriter(p, clock=clock) for p in trace_paths]
    stores = [TracedStorage(MemoryStorage(), w) for w in writers]
    keys = MasterKeys.generate()
    sim = Simulation(
        configs[0],
        settings,
        stores[0],
        work,
        trace_folder=raw,
        keys=keys,
        replicas=list(zip(configs[1:], stores[1:], strict=True)),
    )
    holder["sim"] = sim
    recs = [P2Recorder(sim, i, RECORDER_INCREMENTAL) for i in range(len(configs))]
    engines: dict[tuple[int, str, str], Any] = {}
    for i, (vcfg, replica) in enumerate(zip(configs, sim.replicas, strict=True)):
        engines[(i, vcfg.fetch_policy, vcfg.route)] = (
            sim.query
            if i == 0
            else LocationQuery(replica.pcs, replica.state, replica.registry, sim.hpke, sim.fetcher)
        )
        for s in streams:
            scfg = s.config(vcfg)
            key = (i, scfg.fetch_policy, scfg.route)
            if key not in engines:
                pcs = PCS(
                    scfg,
                    keys,
                    replica.state,
                    replica.store,
                    clock_ms=sim.clock.ms,
                    monotonic=lambda: 1000.0 + sim.clock.seconds(),
                )
                engines[key] = LocationQuery(
                    pcs, replica.state, replica.registry, sim.hpke, sim.fetcher
                )
    gen = np.random.default_rng(seed)
    l_ms = int(cfg.fresh_window * 1000)
    radii = (100.0, 300.0, 600.0, 1000.0)
    times = sorted(float(t) for t in gen.uniform(60, seconds, size=queries))
    asked: dict[tuple[int, str], list[dict[str, Any]]] = {
        (i, s.name): [] for i in range(len(configs)) for s in streams
    }
    step_t, in_step = -1.0, 0
    with _one_index_at_a_time():
        for qi, at in enumerate(times):
            while sim.clock.t < at:
                sim.step()
                for rec in recs:
                    rec.sync()
            site = sim.layout.rsus[int(gen.integers(len(sim.layout.rsus)))]
            lat = site.lat + float(gen.normal(0, 0.001))
            lon = site.lon + float(gen.normal(0, 0.001))
            r = float(radii[int(gen.integers(len(radii)))])
            lo0, hi0 = sorted(int(x) for x in gen.integers(0, cfg.m, size=2))
            now = sim.clock.ms()
            t2_0 = None if gen.random() < 0.5 else now - l_ms - int(gen.integers(1, 600_000))
            selected = sim.query.select(lat, lon, r)
            here = sim.clock.t
            in_step = in_step + 1 if here == step_t else 0
            step_t = here
            for i, vcfg in enumerate(configs):
                for j, s in enumerate(streams):
                    # Drawn above all the same, so the other draws do not move
                    lo, hi = (
                        (lo0, hi0)
                        if s.workload is None
                        else (s.workload.queries[qi].lo, s.workload.queries[qi].hi)
                    )
                    t2 = t2_0 if s.past_windows else None
                    slot = in_step * total_slots + first_slot + i * len(streams) + j
                    offset = SLOT_S / 2 + SLOT_S * slot
                    if offset >= settings.step_s:
                        raise RuntimeError("too many queries in one simulation step")
                    sim.clock.t = here + offset  # this query's own instant
                    start = clock()
                    scfg = s.config(vcfg)
                    engine = engines[(i, scfg.fetch_policy, scfg.route)]
                    result = engine.query(lo, hi, None, t2, lat, lon, r)
                    end = clock()
                    asked[(i, s.name)].append(
                        {
                            "lo": lo,
                            "hi": hi,
                            "t1": None,
                            "t2": t2,
                            "lat": lat,
                            "lon": lon,
                            "r_m": r,
                            "rsus_selected": [e.rsu_id for e in selected],
                            "regions": sorted({e.region_id for e in selected}),
                            "rsus_read": t2 is None or t2 >= now - l_ms,
                            "start": start,
                            "end": end,
                            "results": len(result.rows),
                        }
                    )
            sim.clock.t = here
        sim.drain(600)
        for rec in recs:
            rec.sync()
    for w in writers:
        w.close()
    for tr in sim.traces.values():
        tr.close()

    # Ground truth for RSU attacks: every submitted envelope's digest, opened with the PCS key
    digests: dict[str, dict[str, Any]] = {}
    for d, (rsu_id, wire) in sim.submitted.items():
        body = envelope.open_envelope(wire, sim.hpke, sim.registry.active_key).body
        digests[d.hex()] = {
            "vid": body.vid.hex(),
            "seq": body.seq,
            "type": "RECORD" if body.type == envelope.EnvType.RECORD else "DELETE",
            "rsu_id": rsu_id,
        }

    def base_of(i: int, s: Stream) -> Path:
        if variants is None:
            return out if single else out / s.name
        return out / labels[i] / s.name if s.name else out / labels[i]

    paths: dict[str, Path] = {}
    if STREAMING_EXPORT:
        # One pass over each raw trace, writing each record to the streams that see it: its
        # own stream's when it lies in a query segment, every stream's otherwise (the same
        # rule as leaving out the other streams' segments). Views are then built one stream
        # at a time from those files, so no trace is ever held whole in memory.
        owners = sorted(
            (q["start"], q["end"], (i, name)) for (i, name), qs in asked.items() for q in qs
        )
        routing = OwnedSpans(owners)
        for i in range(len(configs)):
            _split_trace(
                trace_paths[i],
                {(i, s.name): base_of(i, s) / "adversary" / "cloud" / "cs_trace.jsonl"
                 for s in streams},
                routing,
            )  # fmt: skip
        for site in sim.layout.rsus:
            src = raw / f"rsu{site.rsu_id}.jsonl"
            _split_trace(
                src if src.exists() else None,
                {(i, s.name): base_of(i, s) / "adversary" / f"rsu_{site.rsu_id}" / "rsu_trace.jsonl"
                 for i in range(len(configs)) for s in streams},
                routing,
            )  # fmt: skip
    rsu_traces: dict[int, list[dict[str, Any]]] | None = None
    if not STREAMING_EXPORT:
        rsu_traces = {}
        for site in sim.layout.rsus:
            src = raw / f"rsu{site.rsu_id}.jsonl"
            rsu_traces[site.rsu_id] = read_rsu_trace(src) if src.exists() else []
    for i, vcfg in enumerate(configs):
        cloud_trace = None if STREAMING_EXPORT else read_trace(trace_paths[i])
        for s in streams:
            others = [
                (q["start"], q["end"])
                for (oi, oname), qs in asked.items()
                if (oi, oname) != (i, s.name)
                for q in qs
            ]
            found = _export_stream(
                base_of(i, s),
                s,
                vcfg,
                settings,
                seconds,
                queries,
                seed,
                recs[i],
                sim,
                digests,
                cloud_trace,
                rsu_traces,
                asked[(i, s.name)],
                sorted(others),
                None if variants is None else labels[i],
                mode,
            )
            prefix = "" if variants is None else f"{labels[i]}/"
            paths.update({prefix + k: v for k, v in found.items()})
        del cloud_trace
    sim.close()
    return paths


# The export streams its traces (one stream in memory at a time); False runs the in-memory
# export kept as the reference for the test. The recorder syncs incrementally; False runs the
# full directory scan, the reference.
STREAMING_EXPORT = True
RECORDER_INCREMENTAL = True


class OwnedSpans:
    """Disjoint time spans, each with an owner, sorted by start: who owns an instant."""

    def __init__(self, spans: Sequence[tuple[float, float, Any]]) -> None:
        self.spans = list(spans)
        self.starts = [s for s, _, _ in self.spans]

    def owner(self, t: float) -> Any:
        """The owner of the last span starting at or before t, if t is inside it; else None."""
        i = bisect.bisect_right(self.starts, t) - 1
        return self.spans[i][2] if i >= 0 and t <= self.spans[i][1] else None


def _split_trace(src: Path | None, dests: dict[Any, Path], routing: OwnedSpans) -> None:
    """Copy a raw trace, line by line, to each destination that sees each record: the owner's
    when a query segment holds it, every destination when none does, none when another
    owner's does. Lines are re-encoded as the in-memory export wrote them."""
    handles = {}
    try:
        for key, path in dests.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            handles[key] = open(path, "w", encoding="utf-8")  # noqa: SIM115 - closed below
        if src is None:
            return
        with open(src, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                record = json.loads(line)
                text = json.dumps(record, separators=(",", ":")) + "\n"
                owner = routing.owner(record["time"])
                if owner is None:
                    for h in handles.values():
                        h.write(text)
                elif owner in handles:
                    handles[owner].write(text)
    finally:
        for h in handles.values():
            h.close()


class Spans:
    """Time spans sorted by start, with their starts listed once, so that each lookup is a
    binary search (the old per-call list made a stream's export quadratic)."""

    def __init__(self, spans: Sequence[tuple[float, float]]) -> None:
        self.spans = list(spans)
        self.starts = [s for s, _ in self.spans]

    def inside(self, t: float) -> bool:
        """Whether t falls in the last span starting at or before it."""
        i = bisect.bisect_right(self.starts, t) - 1
        return i >= 0 and t <= self.spans[i][1]


def _export_stream(
    base: Path,
    stream: Stream,
    cfg: Config,
    settings: Any,
    seconds: float,
    queries: int,
    seed: int,
    rec: P2Recorder,
    sim: Any,
    digests: dict[str, dict[str, Any]],
    cloud_trace: list[dict[str, Any]] | None,
    rsu_traces: dict[int, list[dict[str, Any]]] | None,
    asked: list[dict[str, Any]],
    others: Sequence[tuple[float, float]],
    variant: str | None = None,
    mode: str = "real",
) -> dict[str, Path]:
    """One stream's adversary views and ground truth, without the other streams' queries.
    With ``cloud_trace`` and ``rsu_traces`` None, the stream's raw traces are already split
    into its folders (the streaming export) and are read from there."""
    prefix = f"{stream.name}/" if stream.name else ""
    stream_cfg = stream.config(cfg)
    policy = stream_cfg.fetch_policy
    cloud_dir = base / "adversary" / "cloud"
    cloud_dir.mkdir(parents=True, exist_ok=True)
    (base / "ground_truth").mkdir(parents=True, exist_ok=True)
    skip = Spans(others)
    if cloud_trace is None:
        trace = read_trace(cloud_dir / "cs_trace.jsonl")
    else:
        trace = [r for r in cloud_trace if not skip.inside(r["time"])]
        (cloud_dir / "cs_trace.jsonl").write_text(
            "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in trace)
        )
    public = {k: v for k, v in dataclasses.asdict(stream_cfg).items() if k in PUBLIC_PARAMETERS}
    segments = [(q["start"], q["end"]) for q in asked]
    cloud_view, mapping = adversary_view(trace, segments, public)
    cloud_view["collusion"] = NO_COLLUSION_NOTE
    asked = [dict(q) for q in asked]
    for q, view_id in zip(asked, mapping, strict=True):
        q["adversary_query"] = view_id
    (cloud_dir / "adversary_view.json").write_text(json.dumps(cloud_view, indent=1) + "\n")
    paths: dict[str, Path] = {f"{prefix}cloud": cloud_dir}
    for site in sim.layout.rsus:
        rsu_dir = base / "adversary" / f"rsu_{site.rsu_id}"
        rsu_dir.mkdir(parents=True, exist_ok=True)
        if rsu_traces is None:
            rtrace = read_rsu_trace(rsu_dir / "rsu_trace.jsonl")
        else:
            rtrace = [r for r in rsu_traces[site.rsu_id] if not skip.inside(r["time"])]
            (rsu_dir / "rsu_trace.jsonl").write_text(
                "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rtrace)
            )
        view = rsu_adversary_view(site.rsu_id, rtrace, stream_cfg)
        (rsu_dir / "adversary_view.json").write_text(json.dumps(view, indent=1) + "\n")
        paths[f"{prefix}rsu_{site.rsu_id}"] = rsu_dir
    workload = stream.workload
    truth = {
        "format": GROUND_TRUTH_FORMAT_P2,
        "warning": "Scoring only. Never give this file to an attack or merge it with any "
        "adversary view.",
        "collusion": NO_COLLUSION_NOTE,
        "trace_mode": mode,
        "queries": asked,
        "records": rec.intervals,
        "indexes": list(rec.indexes.values()),
        "envelopes": digests,
        "rsus": [
            {
                "rsu_id": s.rsu_id,
                "lat": s.lat,
                "lon": s.lon,
                "coverage_m": s.coverage_m,
                "region_id": s.rsu_id,
            }
            for s in sim.layout.rsus
        ],
        "reports": [
            {
                "vid": r.vid.hex(),
                "seq": r.seq,
                "ts": r.ts,
                "speed": r.speed,
                "road": r.road,
                "lat": r.lat,
                "lon": r.lon,
                "first_rsu": r.rsu_id,
            }
            for r in sim.reports
        ],
        "config": dataclasses.asdict(stream_cfg),
        "workload": None if workload is None else workload.meta(),
        "run": {
            "seconds": seconds,
            "queries": queries,
            "stream": stream.name,
            "workload": "random_pairs" if workload is None else workload.name,
            "fetch_policy": policy,
            "route": stream_cfg.route,
            "past_windows": stream.past_windows,
            "seed": seed,
            "vehicles": settings.vehicles,
            "grid": [settings.rows, settings.cols],
            "highway_rows": list(settings.highway_rows),
            "delta_s": cfg.delta_s,
            "n_min": cfg.n_min,
            "k_min": cfg.k_min,
            "variant": variant,
        },
    }
    truth_path = base / "ground_truth" / "ground_truth.json"
    truth_path.write_text(json.dumps(truth, indent=1, default=str) + "\n")
    paths[f"{prefix}ground_truth"] = truth_path
    return paths


if __name__ == "__main__":
    sys.exit(main())
