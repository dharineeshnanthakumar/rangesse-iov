"""Evaluation harness (spec section 12): experiments E1 to E5.

Run:  python -m rangesse.eval.bench --quick        (a few minutes, small n; the smoke test)
      python -m rangesse.eval.bench --full         (the real runs; see --estimate)
      python -m rangesse.eval.bench --full --estimate   (prints the planned work, runs nothing)
      python -m rangesse.eval.bench --summarize --out DIR   (rebuild DIR/SUMMARY.md from files)
Options: --out DIR (default results/), --only E1,E3, --seed N (data and query seed, default 2026),
--work-dir DIR (databases; default DIR/tmp, on real storage, not tmpfs).

A long run must not be interrupted by suspend: timed samples use a monotonic clock that stops
while the machine sleeps, but wall-clock durations do not, and a sample that straddles a
suspend can be an outlier. On Linux: systemd-inhibit --what=sleep:idle python -m ...

Each experiment writes DIR/<id>.csv and DIR/<id>.json (metadata: git commit, full configs,
seeds, workloads, Python, CPU, backends, repeats). DIR/SUMMARY.md has one short table each.

E1 storage: I2 bytes per tuple, index-to-payload ratio, PCS directory bytes per record.
E2 build: batch build time vs n; merge time per level; amortised ingest cost per record.
E3 query latency vs R, n and active indexes, split into PCS crypto, CS search and transfer;
   both I1 modes and both routes, over SQLite in-process and over HTTP on localhost.
E4 fetch overhead: payloads fetched / true results, vs R, workload and skew.
E5 trade-offs: Delta vs freshness and query cost; rekey_payloads on vs off (merge cost).
E6 to E8 (Phase 2, P2 §13.3): freshness, staging memory and time to the first index; location
   query latency against the direct_ingest baseline; ingest throughput vs build workers.
   See rangesse.eval.phase2_bench.

Timed points run ``warmup`` untimed times, then ``repeats`` (at least 5) timed times; tables
give the median and p95 over the timed samples. Keys, handles and storage rids always come
from the OS CSPRNG; only the data and the query workloads are seeded.
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import hashlib
import json
import os
import platform
import random
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from rangesse.cloud.server import create_app as create_cloud_app
from rangesse.config import Config, phase1
from rangesse.crypto import MasterKeys, hash_token, new_token
from rangesse.datagen.speeds import Dataset, generate
from rangesse.encoding import IndexTuple, Op
from rangesse.eval import workloads
from rangesse.eval.instrument import Probe, crypto_timer
from rangesse.eval.storage_model import I1_ENTRY_BYTES, I2_ENTRY_BYTES, i1_entries, i2_entries
from rangesse.eval.workloads import Query, Workload
from rangesse.index import IndexMeta, build_index
from rangesse.pcs.core import PCS, MergeResult
from rangesse.pcs.state import DIRECT_REGION, NewRecord, PCSState
from rangesse.serving import serve_in_thread
from rangesse.storage.http import HttpStorage
from rangesse.storage.memory import MemoryStorage
from rangesse.storage.sqlite import SQLiteStorage
from rangesse.storage.trace import TracedStorage, TraceWriter

PAYLOAD_RECORD_BYTES = 16 + 12 + 1024 + 16  # storage rid + nonce + P + tag, as stored on the CS
LOCALHOST_NOTE = (
    "HTTP runs use localhost: no real network latency or bandwidth limit, so transfer times "
    "understate a real deployment."
)


@dataclass(frozen=True)
class Profile:
    name: str
    repeats: int
    warmup: int
    e1_counted: tuple[int, ...]
    e1_built: tuple[int, ...]
    e1_directory: tuple[int, ...]
    e2_build: tuple[int, ...]
    e2_merge_batch: int
    e2_merge_batches: int
    e2_ingest_batch: int
    e2_ingest_batches: int
    e3_n: tuple[int, ...]
    e3_r: tuple[int, ...]
    e3_k: tuple[int, ...]
    e3_k_total: int
    e3_queries: int
    e4_n: int
    e4_skews: tuple[float, ...]
    e4_r: tuple[int, ...]
    e4_queries: int
    e5_deltas: tuple[float, ...]
    e5_rate: float
    e5_horizon_s: float
    e5_queries: int
    e5_rekey_batch: int
    e5_rekey_batches: int
    # Phase 2 (P2 §13.3)
    e6_T: tuple[int, ...]
    e6_vehicles: int
    e6_horizon_s: float
    e6_traffic: tuple[int, ...]
    e6_thresholds: tuple[tuple[int, int], ...]
    e7_grid: int
    e7_vehicles: int
    e7_horizon_s: float
    e7_r: tuple[int, ...]
    e7_queries: int
    e8_records: int
    e8_regions: int
    e8_workers: tuple[int, ...]
    e8_envelope_ops: int


def _pow2(lo: int, hi: int) -> tuple[int, ...]:
    return tuple(2**k for k in range(lo, hi + 1))


PROFILES = {
    "quick": Profile(
        name="quick",
        repeats=5,
        warmup=1,
        e1_counted=_pow2(10, 20),
        e1_built=_pow2(10, 12),
        e1_directory=_pow2(10, 14),
        e2_build=_pow2(8, 11),
        e2_merge_batch=256,
        e2_merge_batches=8,
        e2_ingest_batch=256,
        e2_ingest_batches=8,
        e3_n=(2**10, 2**11),
        e3_r=(1, 5, 10, 20, 50),
        e3_k=(1, 2, 4),
        e3_k_total=2**11,
        e3_queries=8,
        e4_n=2**12,
        e4_skews=(0.0, 0.5, 0.9),
        e4_r=(1, 5, 10, 20, 50),
        e4_queries=25,
        e5_deltas=(10, 30, 60, 120, 300),
        e5_rate=2.0,
        e5_horizon_s=1200,
        e5_queries=10,
        e5_rekey_batch=256,
        e5_rekey_batches=4,
        e6_T=(2, 5, 10, 20),
        e6_vehicles=10,
        e6_horizon_s=300,
        e6_traffic=(5, 10, 20),
        e6_thresholds=((4, 2), (8, 3), (16, 5)),
        e7_grid=4,
        e7_vehicles=12,
        e7_horizon_s=300,
        e7_r=(100, 400, 800, 1500),
        e7_queries=5,
        e8_records=2048,
        e8_regions=8,
        e8_workers=(1, 2, 4, 8),
        e8_envelope_ops=200,
    ),
    "full": Profile(
        name="full",
        repeats=5,
        warmup=1,
        e1_counted=_pow2(10, 20),
        e1_built=_pow2(10, 14),
        e1_directory=_pow2(10, 20),
        e2_build=_pow2(8, 16),
        e2_merge_batch=2**12,
        e2_merge_batches=16,
        e2_ingest_batch=2**12,
        e2_ingest_batches=16,
        e3_n=_pow2(10, 16)[::2],
        e3_r=(1, 5, 10, 20, 50),
        e3_k=(1, 2, 4, 8, 16),
        e3_k_total=2**14,
        e3_queries=20,
        e4_n=2**14,
        e4_skews=(0.0, 0.25, 0.5, 0.75, 0.9),
        e4_r=(1, 5, 10, 20, 50),
        e4_queries=100,
        e5_deltas=(10, 30, 60, 120, 300),
        e5_rate=20.0,
        e5_horizon_s=3600,
        e5_queries=20,
        e5_rekey_batch=2**12,
        e5_rekey_batches=8,
        e6_T=(1, 2, 5, 10, 20, 40),
        e6_vehicles=30,
        e6_horizon_s=1800,
        e6_traffic=(10, 20, 40, 80),
        e6_thresholds=((4, 2), (16, 3), (64, 5), (256, 10)),
        e7_grid=6,
        e7_vehicles=60,
        e7_horizon_s=1800,
        e7_r=(100, 250, 500, 1000, 1500, 2000),
        e7_queries=20,
        e8_records=2**15,
        e8_regions=8,
        e8_workers=(1, 2, 4, 8),
        e8_envelope_ops=2000,
    ),
}


SUMMARY_COLUMNS: dict[str, list[str]] = {
    "E1_storage": [
        "n",
        "i2_bytes_per_tuple",
        "index_to_payload_local",
        "index_to_payload_remote",
        "directory_bytes_per_record",
        "directory_with_indexes_bytes_per_record",
    ],
    "E2_build": ["part", "n", "level", "median_ms", "p95_ms", "median_us_per_tuple"],
    "E3_query": [
        "sweep",
        "backend",
        "i1_mode",
        "route",
        "n",
        "R",
        "k",
        "total_median_ms",
        "total_p95_ms",
        "crypto_median_ms",
        "cs_median_ms",
        "transfer_median_ms",
        "searches_per_query",
        "mean_true_results",
        "median_us_per_result",
    ],
    "E4_fetch": [
        "skew",
        "workload",
        "fetch_policy",
        "queries",
        "true_results",
        "fetched",
        "overhead",
        "median_overhead_per_query",
    ],
    "E5_tradeoffs": [
        "part",
        "delta_s",
        "rekey_payloads",
        "batches",
        "active_indexes",
        "mean_buffer_age_s",
        "total_median_ms",
        "total_p95_ms",
        "merge_total_s",
        "merge_us_per_record",
        "bytes_down_per_record",
        "bytes_up_per_record",
    ],
}


# --- Statistics and output -----------------------------------------------------------


def median(samples: Sequence[float]) -> float:
    return float(np.median(samples)) if samples else float("nan")


def p95(samples: Sequence[float]) -> float:
    return float(np.percentile(samples, 95)) if samples else float("nan")


def ms(seconds: float) -> float:
    return round(seconds * 1000.0, 3)


def git_commit() -> str | None:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],  # noqa: S607 - read-only, for metadata
            cwd=Path(__file__).resolve().parent,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except OSError:
        return None
    return out.stdout.strip() or None


def cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


WORK_DIR: Path | None = None  # where runs keep their databases; set by main()


def filesystem_type(path: Path) -> str:
    """The filesystem holding path, from /proc/mounts (Linux); "unknown" elsewhere. On tmpfs,
    SQLite's fsync costs nothing, which makes insert and build times optimistic."""
    try:
        target = path.resolve()
        best, kind = "", "unknown"
        for line in Path("/proc/mounts").read_text().splitlines():
            fields = line.split()
            mount = fields[1].replace("\\040", " ")
            if (str(target) == mount or str(target).startswith(mount.rstrip("/") + "/")) and len(
                mount
            ) > len(best):
                best, kind = mount, fields[2]
        return kind
    except OSError:
        return "unknown"


def environment() -> dict[str, Any]:
    import cryptography

    commit = git_commit()
    return {
        "git_commit": commit,
        "git_note": None if commit else "not a git repository, or git unavailable",
        "python": sys.version.split()[0],
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "cpu": cpu_model(),
        "cpu_count": os.cpu_count(),
        "numpy": np.__version__,
        "cryptography": cryptography.__version__,
        "sqlite": sqlite3.sqlite_version,
        "work_dir": None if WORK_DIR is None else str(WORK_DIR),
        "work_dir_filesystem": None if WORK_DIR is None else filesystem_type(WORK_DIR),
    }


@dataclass
class Experiment:
    id: str
    title: str
    rows: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    configs: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    seeds: dict[str, Any] = dataclasses.field(default_factory=dict)
    workloads: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    backends: set[str] = dataclasses.field(default_factory=set)
    columns: dict[str, str] = dataclasses.field(default_factory=dict)
    notes: list[str] = dataclasses.field(default_factory=list)
    summary_columns: list[str] = dataclasses.field(default_factory=list)

    def config(self, cfg: Config) -> None:
        as_dict = dataclasses.asdict(cfg)
        if as_dict not in self.configs:
            self.configs.append(as_dict)

    def workload(self, w: Workload) -> None:
        meta = w.meta()
        if meta not in self.workloads:
            self.workloads.append(meta)


def write_experiment(out: Path, exp: Experiment, profile: Profile, started: float) -> None:
    out.mkdir(parents=True, exist_ok=True)
    fields: list[str] = []
    for row in exp.rows:
        fields += [k for k in row if k not in fields]
    with open(out / f"{exp.id}.csv", "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(exp.rows)
    meta = {
        "experiment": exp.id,
        "title": exp.title,
        "profile": profile.name,
        "repeats": profile.repeats,
        "warmup": profile.warmup,
        "started": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(started)),
        "duration_s": round(time.time() - started, 1),
        "environment": environment(),
        "backends": sorted(exp.backends),
        "configs": exp.configs,
        "seeds": exp.seeds,
        "workloads": exp.workloads,
        "columns": exp.columns,
        "notes": exp.notes,
        "randomness": "keys, handles and storage rids from the OS CSPRNG (not seeded)",
    }
    (out / f"{exp.id}.json").write_text(json.dumps(meta, indent=2, default=str) + "\n")


# --- A PCS on a chosen backend -------------------------------------------------------


@dataclass
class Harness:
    pcs: PCS
    state: PCSState
    cs: Probe  # work at the CS: the backend itself
    client: Probe  # what the PCS sees: the CS's work plus transfer (same as cs in-process)
    backend: str
    keys: MasterKeys

    def with_config(self, cfg: Config) -> PCS:
        """Another PCS over the same state and store, for query-time settings (route)."""
        return PCS(cfg, self.keys, self.state, self.client, clock_ms=self.pcs._clock_ms)


@contextmanager
def harness(
    cfg: Config, backend: str, folder: Path, clock_ms: Callable[[], int]
) -> Iterator[Harness]:
    """backend: "memory", "sqlite" (CS in-process) or "http" (CS server on localhost). The CS
    keeps its trace, as a real one would."""
    tag = uuid.uuid4().hex[:8]
    keys = MasterKeys.generate()
    with ExitStack() as stack:
        stack.callback(remove_run_files, folder, tag)  # registered first, so it runs last
        state = PCSState(folder / f"pcs-{tag}.sqlite")
        stack.callback(state.close)
        writer = TraceWriter(folder / f"trace-{tag}.jsonl")
        stack.callback(writer.close)
        if backend == "memory":
            cs = Probe(TracedStorage(MemoryStorage(), writer), cs_side=True)
            client = cs
        else:
            sqlite_store = SQLiteStorage(folder / f"cs-{tag}.sqlite")
            stack.callback(sqlite_store.close)
            cs = Probe(TracedStorage(sqlite_store, writer), cs_side=True)
            client = cs
            if backend == "http":
                token = new_token()
                url = stack.enter_context(
                    serve_in_thread(create_cloud_app(cs, hash_token(token), writer))
                )
                http = HttpStorage(url, token)
                stack.callback(http.close)
                client = Probe(http, cs_side=False)
            elif backend != "sqlite":
                raise ValueError(f"unknown backend {backend}")
        pcs = PCS(cfg, keys, state, client, clock_ms=clock_ms)
        yield Harness(pcs, state, cs, client, backend, keys)


def load(pcs: PCS, data: Dataset, cuts: Sequence[tuple[int, int]], chunk: int = 4096) -> None:
    """Insert data[start:stop] and build one batch, for each cut."""
    for start, stop in cuts:
        for i in range(start, stop, chunk):
            pcs.insert_many(data.records(i, min(stop, i + chunk)))
        pcs.build_batch()


def even_cuts(n: int, batches: int) -> list[tuple[int, int]]:
    edges = [round(i * n / batches) for i in range(batches + 1)]
    return [(edges[i], edges[i + 1]) for i in range(batches)]


def clock_after(data: Dataset) -> Callable[[], int]:
    """A fixed PCS clock one minute after the last record, so every ts is accepted."""
    end = int(data.ts.max()) + 60_000 if len(data) else 1_700_000_000_000
    return lambda: end


def timed_runs(profile: Profile, run: Callable[[], float], label: str) -> list[float]:
    """run() returns one sample in seconds. Warm-up samples are dropped."""
    samples = []
    for i in range(profile.warmup + profile.repeats):
        sample = run()
        if i >= profile.warmup:
            samples.append(sample)
    progress(f"    {label}: median {ms(median(samples))} ms")
    return samples


def progress(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


# --- E1: storage ---------------------------------------------------------------------


def remove_run_files(folder: Path, tag: str) -> None:
    """Delete one run's databases (with their WAL and shared-memory files) and trace."""
    for path in folder.glob(f"*-{tag}.*"):
        path.unlink(missing_ok=True)


def directory_bytes(folder: Path, n: int) -> tuple[float, float]:
    """PCS directory bytes per record for n indexed records: table only, and with indexes."""
    tag = uuid.uuid4().hex[:8]
    state = PCSState(folder / f"dir-{tag}.sqlite")
    try:
        gen = np.random.default_rng(n)
        rids: list[bytes] = []
        for start in range(0, n, 8192):
            batch = []
            for i in range(start, min(n, start + 8192)):
                rid = os.urandom(16)
                rids.append(rid)
                batch.append(
                    NewRecord(
                        os.urandom(16),
                        rid,
                        int(gen.integers(256)),
                        1_700_000_000_000 + i,
                        b"",
                        vid=os.urandom(8),  # a direct_ingest record: vid, no seq (P2 §10)
                    )
                )
            state.add_records(batch, 0)
        meta = IndexMeta(os.urandom(16), n, 1 << max(1, (n - 1).bit_length()), 0, 0, None)
        # locations become the index_id
        state.commit_batch(meta, DIRECT_REGION, rids, purge_deleted=False)
        conn = state._conn
        names = [
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE tbl_name = 'directory'")
        ]
        sizes = dict(
            conn.execute(
                "SELECT name, SUM(pgsize) FROM dbstat "  # noqa: S608 - placeholders only
                f"WHERE name IN ({','.join('?' * len(names))}) GROUP BY name",
                names,
            ).fetchall()
        )
        return sizes.get("directory", 0) / n, sum(sizes.values()) / n
    finally:
        state.close()
        remove_run_files(folder, tag)


def e1(profile: Profile, seed: int, folder: Path) -> Experiment:
    exp = Experiment("E1_storage", "Storage per tuple vs n")
    exp.backends.add("none (counted) and in-process builds; PCS directory in SQLite")
    cfg = phase1()
    exp.config(cfg)
    biggest = max(profile.e1_counted + profile.e1_built + profile.e1_directory)
    data = generate(biggest, seed=seed)
    exp.seeds["data"] = data.meta()
    mk = os.urandom(32)
    built: dict[int, tuple[int, int]] = {}
    for n in profile.e1_built:
        tuples = [IndexTuple(Op.INS, os.urandom(16), int(a), 1) for a in data.speeds[:n]]
        index = build_index(tuples, mk, cfg.replace(i1_mode="remote"))
        assert index.i1 is not None
        built[n] = (len(index.i2), len(index.i1))
    directories = {n: directory_bytes(folder, n) for n in profile.e1_directory}
    for n in sorted(set(profile.e1_counted) | set(built) | set(directories)):
        i2 = i2_entries(n, cfg.x)
        i1 = i1_entries((int(v) for v in data.speeds[:n]), cfg.big_m, cfg.x)
        if n in built and built[n] != (i2, i1):
            raise AssertionError(f"storage model disagrees with a real build at n = {n}")
        payload = n * PAYLOAD_RECORD_BYTES
        row: dict[str, Any] = {
            "n": n,
            "i2_entries": i2,
            "i2_bytes_per_tuple": round(i2 * I2_ENTRY_BYTES / n, 1),
            "i1_entries_remote": i1,
            "i1_bytes_per_tuple_remote": round(i1 * I1_ENTRY_BYTES / n, 2),
            "c_array_bytes_local": (cfg.m + 1) * 4,
            "payload_bytes_per_record": PAYLOAD_RECORD_BYTES,
            "index_to_payload_local": round(i2 * I2_ENTRY_BYTES / payload, 3),
            "index_to_payload_remote": round(
                (i2 * I2_ENTRY_BYTES + i1 * I1_ENTRY_BYTES) / payload, 3
            ),
            "verified_by_build": n in built,
            "directory_bytes_per_record": round(directories[n][0], 1) if n in directories else "",
            "directory_with_indexes_bytes_per_record": round(directories[n][1], 1)
            if n in directories
            else "",
        }
        exp.rows.append(row)
        progress(f"  E1 n={n}: {row['i2_bytes_per_tuple']} I2 bytes per tuple")
    exp.columns = {
        "i2_entries": "stored I2 entries (59 bytes each) for one batch index of n tuples",
        "i1_entries_remote": "stored I1 entries (50 bytes each) in remote mode, for this data",
        "index_to_payload_local": "I2 bytes / payload bytes on the CS",
        "verified_by_build": "the count was checked against a real build at this n",
        "directory_bytes_per_record": "PCS directory table, SQLite pages, per indexed record",
        "directory_with_indexes_bytes_per_record": "the same, with the directory's indexes",
    }
    exp.notes = [
        "Entry counts are exact: entries have a fixed size and their number depends only on n "
        "and x (I2) or on the distinct values (I1). Counts were checked against real builds "
        f"for n in {list(profile.e1_built)}.",
        "Storage is deterministic, so E1 has no repeats.",
    ]
    exp.summary_columns = SUMMARY_COLUMNS[exp.id]
    return exp


# --- E2: build, merge, ingest ----------------------------------------------------------


def e2(profile: Profile, seed: int, folder: Path) -> Experiment:
    exp = Experiment("E2_build", "Build time, merge time per level, amortised ingest")
    exp.backends.add("sqlite")
    sizes = (
        *profile.e2_build,
        profile.e2_merge_batch * profile.e2_merge_batches,
        profile.e2_ingest_batch * profile.e2_ingest_batches,
    )
    data = generate(max(sizes), seed=seed)
    exp.seeds["data"] = data.meta()
    clock = clock_after(data)

    cfg = phase1()
    exp.config(cfg)
    for n in profile.e2_build:

        def build_once(n: int = n) -> float:
            with harness(cfg, "sqlite", folder, clock) as h:
                h.pcs.insert_many(data.records(0, n))
                start = time.perf_counter()
                h.pcs.build_batch()
                return time.perf_counter() - start

        samples = timed_runs(profile, build_once, f"E2 build n={n}")
        exp.rows.append(
            {
                "part": "build",
                "n": n,
                "level": "",
                "samples": len(samples),
                "median_ms": ms(median(samples)),
                "p95_ms": ms(p95(samples)),
                "median_us_per_tuple": round(median(samples) / n * 1e6, 2),
            }
        )

    merge_cfg = phase1(s=2)
    exp.config(merge_cfg)
    per_level: dict[int, list[float]] = {}
    tuples_per_level: dict[int, int] = {}
    batches = even_cuts(profile.e2_merge_batch * profile.e2_merge_batches, profile.e2_merge_batches)
    for rep in range(profile.warmup + profile.repeats):
        with harness(merge_cfg, "sqlite", folder, clock) as h:
            load(h.pcs, data, batches)
            original = h.pcs._merge

            def timed_merge(
                level: int,
                old_ids: Sequence[bytes],
                h: Harness = h,
                original: Callable[..., MergeResult] = original,
                rep: int = rep,
            ) -> MergeResult:
                start = time.perf_counter()
                result = original(level, old_ids)
                if rep >= profile.warmup:
                    per_level.setdefault(level, []).append(time.perf_counter() - start)
                    tuples_per_level[level] = result.new.n if result.new else 0
                return result

            h.pcs._merge = timed_merge  # type: ignore[method-assign]
            h.pcs.consolidate()
    for level in sorted(per_level):
        samples = per_level[level]
        exp.rows.append(
            {
                "part": "merge",
                "n": tuples_per_level[level],
                "level": level,
                "samples": len(samples),
                "median_ms": ms(median(samples)),
                "p95_ms": ms(p95(samples)),
                "median_us_per_tuple": round(
                    median(samples) / max(1, tuples_per_level[level]) * 1e6, 2
                ),
            }
        )
        progress(f"    E2 merge level {level}: median {ms(median(samples))} ms")

    ingest_cfg = phase1()  # s = 4, as in section 3
    total = profile.e2_ingest_batch * profile.e2_ingest_batches
    cuts = even_cuts(total, profile.e2_ingest_batches)
    parts: dict[str, list[float]] = {"insert": [], "build": [], "merge": [], "total": []}
    for rep in range(profile.warmup + profile.repeats):
        with harness(ingest_cfg, "sqlite", folder, clock) as h:
            spent = {"insert": 0.0, "build": 0.0, "merge": 0.0}
            for start_i, stop in cuts:
                t0 = time.perf_counter()
                h.pcs.insert_many(data.records(start_i, stop))
                t1 = time.perf_counter()
                h.pcs.build_batch()
                t2 = time.perf_counter()
                h.pcs.consolidate()
                t3 = time.perf_counter()
                spent["insert"] += t1 - t0
                spent["build"] += t2 - t1
                spent["merge"] += t3 - t2
            if rep >= profile.warmup:
                for key, value in spent.items():
                    parts[key].append(value / total)
                parts["total"].append(sum(spent.values()) / total)
    for key, samples in parts.items():
        exp.rows.append(
            {
                "part": f"ingest_{key}",
                "n": total,
                "level": "",
                "samples": len(samples),
                "median_ms": "",
                "p95_ms": "",
                "median_us_per_tuple": round(median(samples) * 1e6, 2),
                "p95_us_per_tuple": round(p95(samples) * 1e6, 2),
            }
        )
    progress(f"    E2 ingest: {round(median(parts['total']) * 1e6, 1)} us per record")
    exp.columns = {
        "part": "build: one batch of n; merge: one merge at that level (s = 2); "
        "ingest_*: per record, over a stream of batches with s = 4",
        "n": "tuples in the batch, in the merged index, or in the whole stream",
        "median_us_per_tuple": "median time divided by n, microseconds",
    }
    exp.notes = [
        f"Merges: {profile.e2_merge_batches} batches of {profile.e2_merge_batch} records, s = 2, "
        "cascading to the top level.",
        f"Ingest: {profile.e2_ingest_batches} batches of {profile.e2_ingest_batch} records, each "
        "inserted, built and consolidated (s = 4), as the scheduler would.",
        "Backend: CS in-process on SQLite, PCS state in SQLite (synchronous = FULL).",
    ]
    exp.summary_columns = SUMMARY_COLUMNS[exp.id]
    return exp


# --- E3: query latency -------------------------------------------------------------------


@dataclass
class QueryCost:
    total: float
    crypto: float
    cs: float
    transfer: float
    other: float
    searches: int
    fetched: int
    results: int


def run_query(h: Harness, pcs: PCS, clock: Any, q: Query) -> QueryCost:
    h.cs.reset()
    if h.client is not h.cs:
        h.client.reset()
    clock.reset()
    start = time.perf_counter()
    result = pcs.query(q.lo, q.hi, q.t1, q.t2)
    total = time.perf_counter() - start
    cs = h.cs.seconds("search", "get_payloads")
    seen = h.client.seconds("search", "get_payloads")
    transfer = max(0.0, seen - cs) if h.client is not h.cs else 0.0
    return QueryCost(
        total=total,
        crypto=clock.seconds,
        cs=cs,
        transfer=transfer,
        other=total - clock.seconds - seen,
        searches=h.client.stat("search").count,
        fetched=h.client.stat("get_payloads").items_in,
        results=len(result),
    )


def latency_row(costs: Sequence[QueryCost], **labels: Any) -> dict[str, Any]:
    row: dict[str, Any] = dict(labels)
    row["samples"] = len(costs)
    for part in ("total", "crypto", "cs", "transfer", "other"):
        values = [getattr(c, part) for c in costs]
        row[f"{part}_median_ms"] = ms(median(values))
        row[f"{part}_p95_ms"] = ms(p95(values))
    row["searches_per_query"] = round(float(np.mean([c.searches for c in costs])), 2)
    row["fetched_per_query"] = round(float(np.mean([c.fetched for c in costs])), 2)
    row["results_per_query"] = round(float(np.mean([c.results for c in costs])), 2)
    return row


def measure_workload(profile: Profile, h: Harness, pcs: PCS, workload: Workload) -> list[QueryCost]:
    costs: list[QueryCost] = []
    with crypto_timer() as clock:
        for q in workload.queries[: max(1, profile.warmup * 3)]:
            run_query(h, pcs, clock, q)  # warm-up, not recorded
        for _ in range(profile.repeats):
            costs += [run_query(h, pcs, clock, q) for q in workload.queries]
    return costs


def true_counts(data: Dataset, n: int, w: Workload, m: int = 256) -> list[int]:
    """Live records among the first n of data matching each query (speed clamped to m - 1)."""
    speeds = np.clip(data.speeds[:n], 0, m - 1)
    ts = data.ts[:n]
    out = []
    for q in w.queries:
        hit = (speeds >= q.lo) & (speeds <= q.hi)
        if q.t1 is not None:
            hit &= ts >= q.t1
        if q.t2 is not None:
            hit &= ts <= q.t2
        out.append(int(hit.sum()))
    return out


def sample_id(w: Workload) -> str:
    """A short fingerprint of a workload's queries, to show two rows used the same sample."""
    text = ";".join(f"{q.lo},{q.hi},{q.t1},{q.t2}" for q in w.queries)
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def e3_row(
    costs: Sequence[QueryCost], truth: Sequence[int], w: Workload, order: int, **labels: Any
) -> dict[str, Any]:
    """latency_row plus the true results per query and the latency per returned record."""
    row = latency_row(costs, **labels)
    per_result = [c.total / c.results for c in costs if c.results]
    row["mean_true_results"] = round(float(np.mean(truth)), 2)
    row["correct"] = all(c.results == truth[i % len(truth)] for i, c in enumerate(costs))
    row["median_us_per_result"] = round(median(per_result) * 1e6, 1) if per_result else ""
    row["query_sample"] = sample_id(w)
    row["run_order"] = order
    return row


def e3(profile: Profile, seed: int, folder: Path) -> Experiment:
    exp = Experiment("E3_query", "Query latency vs R, n and active indexes")
    biggest = max(max(profile.e3_n), profile.e3_k_total)
    data = generate(biggest, seed=seed)
    exp.seeds["data"] = data.meta()
    exp.seeds["queries"] = seed + 1
    exp.seeds["run_order"] = seed + 3
    clock_ms = clock_after(data)
    r_main = 10 if 10 in profile.e3_r else profile.e3_r[0]
    n_max = max(profile.e3_n)
    # One query sample per (R) and per (k), shared by every backend, I1 mode and route
    fixed = {r: workloads.fixed_width(r, profile.e3_queries, seed=seed + 1) for r in profile.e3_r}
    fixed.setdefault(r_main, workloads.fixed_width(r_main, profile.e3_queries, seed=seed + 1))
    windowed: dict[int, Workload] = {}
    for k in profile.e3_k:
        cuts = even_cuts(profile.e3_k_total, k)
        windows = [(int(data.ts[a]), int(data.ts[b - 1])) for a, b in cuts]
        windowed[k] = fixed[r_main].with_windows(windows, seed=seed + 2)
    for w in [*fixed.values(), *windowed.values()]:
        exp.workload(w)

    # Every configuration point, in a seeded random order (and routes in random order too),
    # so that drift over the run (heat, caches, background load) does not line up with one
    # backend, I1 mode or route
    tasks: list[tuple[str, str, str, int]] = [
        (backend, mode, sweep, value)
        for backend in ("sqlite", "http")
        for mode in ("local", "remote")
        for sweep, values in (("n", profile.e3_n), ("k", profile.e3_k))
        for value in values
    ]
    order_rng = random.Random(seed + 3)  # noqa: S311 - run order only, not a secret
    order_rng.shuffle(tasks)
    rows: list[dict[str, Any]] = []
    run = 0
    for backend, mode, sweep, value in tasks:
        exp.backends.add(backend)
        base = phase1(i1_mode=mode)
        exp.config(base)
        if sweep == "n":
            n = value
            with harness(base, backend, folder, clock_ms) as h:
                load(h.pcs, data, [(0, n)])
                rs = list(profile.e3_r) if n == n_max else [r_main]
                order_rng.shuffle(rs)
                for r in rs:
                    w = fixed[r]
                    costs = measure_workload(profile, h, h.pcs, w)
                    labels = {"backend": backend, "i1_mode": mode, "route": "all", "n": n}
                    labels |= {"R": r, "k": 1, "workload": w.name}
                    truth = true_counts(data, n, w)
                    if n == n_max:
                        rows.append(e3_row(costs, truth, w, run, sweep="R", **labels))
                    if n != n_max or r == r_main:  # that point also belongs to the n sweep
                        rows.append(e3_row(costs, truth, w, run, sweep="n", **labels))
                    run += 1
                    progress(f"  E3 {backend} {mode} n={n} R={r}: {rows[-1]['total_median_ms']} ms")
        else:
            k = value
            with harness(base, backend, folder, clock_ms) as h:
                load(h.pcs, data, even_cuts(profile.e3_k_total, k))
                w = windowed[k]
                truth = true_counts(data, profile.e3_k_total, w)
                routes = ["all", "scoped"]
                order_rng.shuffle(routes)
                for route in routes:
                    cfg = base.replace(route=route)
                    exp.config(cfg)
                    costs = measure_workload(profile, h, h.with_config(cfg), w)
                    rows.append(
                        e3_row(
                            costs,
                            truth,
                            w,
                            run,
                            sweep="k",
                            backend=backend,
                            i1_mode=mode,
                            route=route,
                            n=profile.e3_k_total,
                            R=r_main,
                            k=k,
                            workload=w.name + "+window",
                        )
                    )
                    run += 1
                    progress(
                        f"  E3 {backend} {mode} k={k} {route}: {rows[-1]['total_median_ms']} ms"
                    )
    # Report in a fixed order, whatever order the points ran in
    sweep_rank = {"R": 0, "n": 1, "k": 2}
    exp.rows = sorted(
        rows,
        key=lambda x: (
            x["backend"] != "sqlite", x["i1_mode"] != "local", sweep_rank[x["sweep"]],
            x["n"], x["R"], x["k"], x["route"] != "all",
        ),
    )  # fmt: skip
    exp.columns = {
        "sweep": "R: range width at the largest n; n: dataset size at R = 10; k: active indexes, "
        "same total records split into k batches, each query with one batch's time window",
        "total": "wall time of PCS.query",
        "crypto": "time in the PCS's PRF, KDF and AEAD calls (summed over threads)",
        "cs": "time the CS spent serving search and get_payloads (summed over calls)",
        "transfer": "PCS-side call time minus CS time: HTTP, serialisation, base64 (0 in-process)",
        "other": "total minus crypto minus PCS-side call time: snapshot, combine, decode",
        "mean_true_results": "records matching each query, counted from the dataset; mean "
        "over the workload's queries",
        "correct": "every timed query returned exactly its true results",
        "median_us_per_result": "median over queries with results of total / results, "
        "microseconds per returned record",
        "query_sample": "fingerprint of the queries (and windows): rows with the same value "
        "ran the same sample",
        "run_order": "position in the seeded random order the points ran in",
    }
    exp.notes = [
        LOCALHOST_NOTE,
        "With k > 1 indexes the PCS queries them in parallel threads, so the parts are summed "
        "over threads and can add up to more than the total; 'other' can then be negative.",
        "p95 is often several times the median: queries of the same width return very "
        "different numbers of records, depending on where the range falls in the data.",
        "Each point: warm-up queries, then the workload repeated "
        f"{profile.repeats} times; median and p95 over all timed queries.",
        "The local vs remote I1 and route all vs scoped trade-offs of section 12 are the "
        "i1_mode and route columns here.",
        "Configurations (backend x I1 mode x n or k, and the routes and R values within one) "
        f"ran in a random order (seed {seed + 3}, column run_order); rows are listed in a "
        "fixed order. Each R and each k has one query sample, shared by both backends, both "
        "I1 modes and both routes (column query_sample).",
    ]
    exp.summary_columns = SUMMARY_COLUMNS[exp.id]
    return exp


# --- E4: fetch overhead --------------------------------------------------------------------


def e4(profile: Profile, seed: int, folder: Path) -> Experiment:
    exp = Experiment("E4_fetch", "Payloads fetched / true results")
    exp.backends.add("memory")
    exp.seeds["queries"] = seed + 1
    exp.seeds["data"] = []
    for skew in profile.e4_skews:
        data = generate(profile.e4_n, seed=seed, skew=skew)
        exp.seeds["data"].append(data.meta())
        mix = [
            workloads.fixed_width(r, profile.e4_queries, seed=seed + 1) for r in profile.e4_r
        ] + [
            workloads.uniform(profile.e4_queries, seed=seed + 1),
            workloads.realistic(profile.e4_queries, seed=seed + 1),
        ]
        for policy in ("all_l2", "live_only"):
            cfg = phase1(fetch_policy=policy)
            exp.config(cfg)
            with harness(cfg, "memory", folder, clock_after(data)) as h:
                load(h.pcs, data, [(0, len(data))])
                for w in mix:
                    exp.workload(w)
                    fetched = results = empty = 0
                    ratios: list[float] = []
                    for q in w.queries:
                        h.cs.reset()
                        got = len(h.pcs.query(q.lo, q.hi))
                        f = h.cs.stat("get_payloads").items_in
                        fetched += f
                        results += got
                        if got:
                            ratios.append(f / got)
                        else:
                            empty += 1
                    exp.rows.append(
                        {
                            "skew": skew,
                            "workload": w.name,
                            "R": w.params.get("R", ""),
                            "fetch_policy": policy,
                            "queries": len(w.queries),
                            "true_results": results,
                            "fetched": fetched,
                            "overhead": round(fetched / results, 3) if results else "",
                            "median_overhead_per_query": round(median(ratios), 3) if ratios else "",
                            "p95_overhead_per_query": round(p95(ratios), 3) if ratios else "",
                            "queries_without_results": empty,
                        }
                    )
            progress(f"  E4 skew={skew} {policy}: done")
    exp.columns = {
        "overhead": "payloads fetched / true results, over the whole workload",
        "median_overhead_per_query": "per-query ratio, over queries with at least one result",
        "fetched": "rids requested in get_payloads (false positives and dummies included)",
    }
    exp.notes = [
        f"One index of n = {profile.e4_n} records per skew; local I1, route all.",
        "Counts are deterministic for a given dataset and workload, so E4 has no repeats.",
        "With live_only the PCS fetches only live matches, so overhead is 1 by construction.",
    ]
    exp.summary_columns = SUMMARY_COLUMNS[exp.id]
    return exp


# --- E5: trade-offs ---------------------------------------------------------------------------


def e5(profile: Profile, seed: int, folder: Path) -> Experiment:
    exp = Experiment("E5_tradeoffs", "Delta vs freshness and query cost; rekeying cost")
    exp.backends.add("sqlite")
    n = int(profile.e5_rate * profile.e5_horizon_s)
    start_ms = 1_700_000_000_000
    data = generate(n, seed=seed, start_ms=start_ms, span_ms=int(profile.e5_horizon_s * 1000))
    exp.seeds["data"] = data.meta()
    exp.seeds["queries"] = seed + 1
    w = workloads.fixed_width(10, profile.e5_queries, seed=seed + 1)
    exp.workload(w)
    cfg = phase1()  # s = 4, as in section 3
    exp.config(cfg)
    for delta in profile.e5_deltas:
        sim = {"now": start_ms}

        def sim_clock(sim: dict[str, int] = sim) -> int:
            return sim["now"]

        with harness(cfg, "sqlite", folder, sim_clock) as h:
            ages: list[float] = []
            build_s = merge_s = 0.0
            i = 0
            boundary = start_ms
            while i < n or boundary < start_ms + profile.e5_horizon_s * 1000:
                boundary += int(delta * 1000)
                j = int(np.searchsorted(data.ts, boundary, side="left"))
                sim["now"] = boundary
                if j > i:
                    h.pcs.insert_many(data.records(i, j))
                    ages += [(boundary - int(t)) / 1000 for t in data.ts[i:j]]
                t0 = time.perf_counter()
                h.pcs.build_batch()
                t1 = time.perf_counter()
                h.pcs.consolidate()
                build_s += t1 - t0
                merge_s += time.perf_counter() - t1
                i = j
                if boundary >= start_ms + profile.e5_horizon_s * 1000 and i >= n:
                    break
            levels: dict[int, int] = {}
            for entry in h.state.manifest():
                levels[entry.level] = levels.get(entry.level, 0) + 1
            costs = measure_workload(profile, h, h.pcs, w)
            row = latency_row(costs, part="delta", delta_s=delta)
            row.update(
                {
                    "records": n,
                    "batches": int(np.ceil(profile.e5_horizon_s / delta)),
                    "active_indexes": sum(levels.values()),
                    "levels": json.dumps(levels, sort_keys=True),
                    "mean_buffer_age_s": round(float(np.mean(ages)), 1),
                    "max_buffer_age_s": round(float(np.max(ages)), 1),
                    "build_total_s": round(build_s, 3),
                    "merge_total_s": round(merge_s, 3),
                }
            )
            exp.rows.append(row)
            progress(
                f"  E5 Delta={delta}s: {row['active_indexes']} indexes,"
                f" {row['total_median_ms']} ms per query"
            )

    total = profile.e5_rekey_batch * profile.e5_rekey_batches
    rekey_data = generate(total, seed=seed)
    for rekey in (False, True):
        rcfg = phase1(s=2, rekey_payloads=rekey)
        exp.config(rcfg)
        moved: dict[str, list[float]] = {"down": [], "up": []}

        def merge_once(rcfg: Config = rcfg, moved: dict[str, list[float]] = moved) -> float:
            with harness(rcfg, "sqlite", folder, clock_after(rekey_data)) as h:
                load(h.pcs, rekey_data, even_cuts(total, profile.e5_rekey_batches))
                h.cs.reset()
                start = time.perf_counter()
                h.pcs.consolidate()
                elapsed = time.perf_counter() - start
                moved["down"].append(
                    h.cs.stat("get_payloads").bytes_out + h.cs.stat("dump_dict").bytes_out
                )
                moved["up"].append(
                    h.cs.stat("put_payloads").bytes_in + h.cs.stat("put_dict").bytes_in
                )
                return elapsed

        samples = timed_runs(profile, merge_once, f"E5 rekey={rekey}")
        exp.rows.append(
            {
                "part": "rekey",
                "rekey_payloads": rekey,
                "records": total,
                "samples": len(samples),
                "total_median_ms": ms(median(samples)),
                "total_p95_ms": ms(p95(samples)),
                "merge_us_per_record": round(median(samples) / total * 1e6, 1),
                "bytes_down_per_record": round(median(moved["down"]) / total, 1),
                "bytes_up_per_record": round(median(moved["up"]) / total, 1),
            }
        )
    exp.columns = {
        "mean_buffer_age_s": "time a record waits in the PCS buffer (plaintext, PCS only) "
        "before its batch is built and its ciphertext is on the CS. Records are searchable "
        "at once in any case (7.4 step 4)",
        "active_indexes": "indexes in the manifest at the end of the run (s = 4 merges)",
        "total_*_ms": "delta rows: query latency at the end of the run; rekey rows: time of the "
        "whole cascade of merges",
        "bytes_down_per_record": "dictionaries and payloads downloaded during consolidation",
    }
    exp.notes = [
        f"Delta rows: records arrive at {profile.e5_rate} per second for {profile.e5_horizon_s} "
        "s of simulated time; every Delta the PCS builds a batch and consolidates (s = 4).",
        f"Rekey rows: {profile.e5_rekey_batches} batches of {profile.e5_rekey_batch} records, "
        "merged with s = 2.",
        "Local vs remote I1 and route all vs scoped: see E3.",
    ]
    exp.summary_columns = SUMMARY_COLUMNS[exp.id]
    return exp


# --- Summary and CLI ------------------------------------------------------------------------

from rangesse.eval import phase2_bench  # noqa: E402 - it uses the helpers above

SUMMARY_COLUMNS.update(phase2_bench.SUMMARY_COLUMNS)
EXPERIMENTS: dict[str, Callable[[Profile, int, Path], Experiment]] = {
    "E1": e1,
    "E2": e2,
    "E3": e3,
    "E4": e4,
    "E5": e5,
    "E6": phase2_bench.e6,
    "E7": phase2_bench.e7,
    "E8": phase2_bench.e8,
}


def summary_table(rows: Sequence[dict[str, Any]], wanted: Sequence[str]) -> list[str]:
    """One Markdown table; rows with scope = point are per-point detail, kept in the CSV."""
    rows = [row for row in rows if row.get("scope", "") != "point"]
    columns = [c for c in wanted if any(row.get(c, "") != "" for row in rows)]
    lines = ["| " + " | ".join(columns) + " |", "|" + " --- |" * len(columns)]
    for row in rows:
        lines.append("| " + " | ".join(str(row.get(c, "")) for c in columns) + " |")
    return lines


def summarize(out: Path) -> Path:
    """(Re)build OUT/SUMMARY.md from the CSV and JSON files in OUT, and OUT/RUN_NOTES.md if
    present. Uses only what the run recorded, so it can be rerun at any time."""
    found: list[tuple[dict[str, Any], list[dict[str, str]]]] = []
    for exp_id in SUMMARY_COLUMNS:
        csv_path, json_path = out / f"{exp_id}.csv", out / f"{exp_id}.json"
        if csv_path.exists() and json_path.exists():
            with open(csv_path, newline="", encoding="utf-8") as fh:
                found.append((json.loads(json_path.read_text()), list(csv.DictReader(fh))))
    if not found:
        raise FileNotFoundError(f"no experiment results in {out}")
    first = found[0][0]
    env = first["environment"]
    commit = env["git_commit"] or f"none ({env['git_note']})"
    minutes = round(sum(meta["duration_s"] for meta, _ in found) / 60, 1)
    lines = [
        "# Evaluation results",
        "",
        f"Profile `{first['profile']}`, {first['repeats']} timed repeats after {first['warmup']} "
        f"warm-up per timed point; median and p95. Wall-clock run time {minutes} min.",
        f"Python {env['python']}, {env['cpu']} ({env['cpu_count']} logical CPUs), "
        f"SQLite {env['sqlite']}, databases on {env['work_dir_filesystem']}. Git commit: {commit}.",
        "Each experiment's CSV and JSON metadata (configs, seeds, workloads) are alongside.",
        "",
        f"**Network.** {LOCALHOST_NOTE}",
        "",
    ]
    notes = out / "RUN_NOTES.md"
    if notes.exists():
        lines += ["## Run notes", "", notes.read_text().strip(), ""]
    for meta, rows in found:
        lines += [f"## {meta['experiment']}: {meta['title']}", ""]
        lines += summary_table(rows, SUMMARY_COLUMNS[meta["experiment"]])
        lines += [""] + [f"- {note}" for note in meta["notes"]] + [""]
    path = out / "SUMMARY.md"
    path.write_text("\n".join(lines))
    return path


def estimate(profile: Profile) -> str:
    """The planned work, in units that the quick run's timings can be scaled by."""
    builds = sum(profile.e2_build) * (profile.warmup + profile.repeats)
    merges = profile.e2_merge_batch * profile.e2_merge_batches * (profile.warmup + profile.repeats)
    ingest = (
        profile.e2_ingest_batch * profile.e2_ingest_batches * (profile.warmup + profile.repeats)
    )
    e3_loads = 4 * (sum(profile.e3_n) + profile.e3_k_total * len(profile.e3_k))
    e3_queries = (
        4
        * profile.e3_queries
        * profile.repeats
        * (len(profile.e3_r) + len(profile.e3_n) - 1 + 2 * len(profile.e3_k))
    )
    e4_loads = len(profile.e4_skews) * 2 * profile.e4_n
    e4_queries = len(profile.e4_skews) * 2 * profile.e4_queries * (len(profile.e4_r) + 2)
    e5_records = int(profile.e5_rate * profile.e5_horizon_s) * len(profile.e5_deltas)
    rekey = (
        2 * profile.e5_rekey_batch * profile.e5_rekey_batches * (profile.warmup + profile.repeats)
    )
    return json.dumps(
        {
            "profile": profile.name,
            "tuples built (E2 builds)": builds,
            "tuples merged (E2 merges, levels summed later)": merges,
            "records ingested (E2 stream)": ingest,
            "records loaded (E3)": e3_loads,
            "queries timed (E3)": e3_queries,
            "records loaded (E4)": e4_loads,
            "queries (E4)": e4_queries,
            "records ingested (E5 Delta)": e5_records,
            "records merged (E5 rekey)": rekey,
            "largest E1 directory n": max(profile.e1_directory),
            "simulated seconds (E6)": profile.e6_horizon_s
            * (len(profile.e6_T) + len(profile.e6_traffic) + len(profile.e6_thresholds)),
            "simulated seconds (E7)": profile.e7_horizon_s,
            "location and baseline queries timed (E7)": len(profile.e7_r)
            * 2
            * 2
            * profile.e7_queries
            * profile.repeats,
            "records ingested (E8)": profile.e8_records
            * (len(profile.e8_workers) + 1 + 2 * (profile.warmup + profile.repeats)),
        },
        indent=2,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="rangesse evaluation harness (spec section 12)")
    which = parser.add_mutually_exclusive_group()
    which.add_argument("--quick", action="store_true", help="small n, a few minutes")
    which.add_argument("--full", action="store_true", help="the real runs")
    parser.add_argument("--out", default="results", help="output folder (default results/)")
    parser.add_argument("--only", help="comma-separated experiment ids, e.g. E1,E3")
    parser.add_argument("--seed", type=int, default=2026, help="data and query seed")
    parser.add_argument("--estimate", action="store_true", help="print the planned work and exit")
    parser.add_argument(
        "--work-dir",
        help="where runs keep their databases (default OUT/tmp). Use real storage, not tmpfs: "
        "on tmpfs SQLite's fsync is free and insert and build times come out optimistic",
    )
    parser.add_argument(
        "--summarize",
        action="store_true",
        help="rebuild OUT/SUMMARY.md from the CSV and JSON files there (and OUT/RUN_NOTES.md), "
        "then exit",
    )
    args = parser.parse_args(argv)
    if args.summarize:
        print(summarize(Path(args.out)))
        return 0
    if not (args.quick or args.full):
        parser.error("one of --quick, --full or --summarize is required")
    profile = PROFILES["quick" if args.quick else "full"]
    if args.estimate:
        print(estimate(profile))
        return 0
    chosen = [e.strip().upper() for e in args.only.split(",")] if args.only else list(EXPERIMENTS)
    unknown = [e for e in chosen if e not in EXPERIMENTS]
    if unknown:
        parser.error(f"unknown experiments: {unknown}")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    global WORK_DIR
    WORK_DIR = Path(args.work_dir) if args.work_dir else out / "tmp"
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    progress(f"work dir {WORK_DIR} on {filesystem_type(WORK_DIR)}")
    began = time.time()
    with tempfile.TemporaryDirectory(prefix="rangesse-bench-", dir=WORK_DIR) as tmp:
        for name in chosen:
            progress(f"{name} ({profile.name})")
            started = time.time()
            write_experiment(
                out, EXPERIMENTS[name](profile, args.seed, Path(tmp)), profile, started
            )
    summarize(out)
    progress(f"done in {round((time.time() - began) / 60, 1)} min; results in {out}/")
    return 0


if __name__ == "__main__":
    # Run through the imported module, so phase2_bench and this run share one copy of it
    from rangesse.eval import bench as _bench

    main = _bench.main
    sys.exit(main())
