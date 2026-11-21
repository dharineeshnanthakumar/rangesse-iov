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
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import numpy as np

from rangesse.config import Config, phase1
from rangesse.crypto import MasterKeys
from rangesse.datagen.speeds import Dataset, generate
from rangesse.eval import workloads
from rangesse.eval.workloads import Query, Workload
from rangesse.pcs.core import PCS, Record
from rangesse.pcs.state import PCSState, RecordState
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


def workload_from(spec: str, count: int, seed: int, m: int) -> Workload:
    if spec == "uniform":
        return workloads.uniform(count, m, seed=seed)
    if spec == "realistic":
        return workloads.realistic(count, m, seed=seed)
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
    parser.add_argument("--workload", default="uniform", help="uniform, realistic or fixed:R")
    parser.add_argument("--deletes", type=int, default=50)
    parser.add_argument("--rekey", action="store_true", help="rekey_payloads on")
    parser.add_argument("--i1-mode", choices=("local", "remote"), default="local")
    parser.add_argument("--route", choices=("all", "scoped"), default="all")
    parser.add_argument("--skew", type=float, default=0.0)
    parser.add_argument("--seed", type=int, default=2026)
    args = parser.parse_args(argv)
    cfg = phase1(i1_mode=args.i1_mode, route=args.route, rekey_payloads=args.rekey)
    data = generate(args.records, seed=args.seed, skew=args.skew)
    workload = workload_from(args.workload, args.queries, args.seed + 1, cfg.m)
    adversary, truth = run(
        Path(args.out), cfg, data, workload, args.batches, args.deletes, args.seed
    )
    print(f"adversary view: {adversary}\nground truth:   {truth}  (scoring only)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
