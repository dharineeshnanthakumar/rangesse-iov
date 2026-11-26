"""Per-query latency probe: what do slow queries have in common?

E3 and E7 report a median and p95 over many queries. This probe times each query of an
E3-like setup separately and records what might explain a slow one: results returned,
payloads fetched, cloud searches, the garbage collections that ran during it (count, gen-2
count, time), the part of its time spent in crypto, at the cloud and in transfer, its
position after the load and build, and the repetition. One warm-up pass over the queries
(rep 0), then five timed passes.

    python -m rangesse.eval.probe_latency --out DIR [--work-dir DIR]

Writes DIR/<setup>.csv, one row per query run, and DIR/probe_latency.json (environment,
including the git commit, setups, seeds and timings), for four setups: n = 2^16 at R = 10 on SQLite
(local I1) and over HTTP (remote I1), and n = 2^14 split into k = 16 indexes, route all, on
SQLite and over HTTP. Databases go to --work-dir (default DIR/tmp); use real storage, as the
evaluation does. Nothing here changes the scheme or the evaluation.
"""

from __future__ import annotations

import argparse
import csv
import gc
import json
import time
from pathlib import Path
from typing import Any

from rangesse.config import phase1
from rangesse.datagen.speeds import generate
from rangesse.eval import bench, workloads
from rangesse.eval.instrument import crypto_timer

SETUPS: list[tuple[str, str, str, int, int, int, str]] = [
    # name, backend, I1 mode, n, k, R, route
    ("sqlite_local_n65536_R10", "sqlite", "local", 2**16, 1, 10, "all"),
    ("http_remote_n65536_R10", "http", "remote", 2**16, 1, 10, "all"),
    ("sqlite_local_n16384_k16_all", "sqlite", "local", 2**14, 16, 10, "all"),
    ("http_local_n16384_k16_all", "http", "local", 2**14, 16, 10, "all"),
]
QUERIES = 20
PASSES = 6  # one warm-up pass, then five timed

_gc: dict[str, float] = {"count": 0, "seconds": 0.0, "gen2": 0, "start": 0.0}


def _gc_callback(phase: str, info: dict[str, Any]) -> None:
    if phase == "start":
        _gc["start"] = time.perf_counter()
    else:
        _gc["count"] += 1
        _gc["seconds"] += time.perf_counter() - _gc["start"]
        _gc["gen2"] += info["generation"] == 2


def probe(
    out: Path, work: Path, name: str, backend: str, mode: str, n: int, k: int, r: int, route: str
) -> Path:
    data = generate(max(n, 2**14), seed=1)
    cfg = phase1(i1_mode=mode, route=route)
    w = workloads.fixed_width(r, QUERIES, seed=2)
    cuts = bench.even_cuts(n, k)
    if k > 1:
        windows = [(int(data.ts[a]), int(data.ts[b - 1])) for a, b in cuts]
        w = w.with_windows(windows, seed=3)
    rows: list[dict[str, Any]] = []
    with bench.harness(cfg, backend, work, bench.clock_after(data)) as h:
        bench.load(h.pcs, data, cuts)
        truth = bench.true_counts(data, n, w)
        pos = 0
        with crypto_timer() as clock:
            for rep in range(PASSES):
                for qi, q in enumerate(w.queries):
                    before = dict(_gc)
                    c = bench.run_query(h, h.pcs, clock, q)
                    rows.append(
                        {
                            "setup": name,
                            "rep": rep,  # 0 is the warm-up pass
                            "pos": pos,  # queries since the load and build
                            "query": qi,
                            "lo": q.lo,
                            "hi": q.hi,
                            "true": truth[qi],
                            "results": c.results,
                            "fetched": c.fetched,
                            "searches": c.searches,
                            "ms": round(c.total * 1000, 3),
                            "crypto_ms": round(c.crypto * 1000, 3),
                            "cs_ms": round(c.cs * 1000, 3),  # summed over parallel indexes
                            "transfer_ms": round(c.transfer * 1000, 3),
                            "gc_runs": int(_gc["count"] - before["count"]),
                            "gc_gen2": int(_gc["gen2"] - before["gen2"]),
                            "gc_ms": round((_gc["seconds"] - before["seconds"]) * 1000, 3),
                        }
                    )
                    pos += 1
    path = out / f"{name}.csv"
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="per-query latency probe (E3-like setups)")
    parser.add_argument("--out", required=True, help="folder for the per-setup CSV files")
    parser.add_argument("--work-dir", help="databases (default OUT/tmp); use real storage")
    args = parser.parse_args(argv)
    out = Path(args.out)
    work = Path(args.work_dir) if args.work_dir else out / "tmp"
    out.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    bench.WORK_DIR = work
    started = time.time()
    gc.callbacks.append(_gc_callback)
    try:
        for setup in SETUPS:
            path = probe(out, work, *setup)
            bench.progress(f"{setup[0]}: {path}")
    finally:
        gc.callbacks.remove(_gc_callback)
    meta = {
        "experiment": "probe_latency",
        "title": "Per-query latency probe (E3-like setups)",
        "profile": "probe",
        "started": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(started)),
        "duration_s": round(time.time() - started, 1),
        "environment": bench.environment(),
        "setups": [
            dict(zip(("name", "backend", "i1_mode", "n", "k", "R", "route"), s, strict=True))
            for s in SETUPS
        ],
        "seeds": {"data": 1, "queries": 2, "windows": 3},
        "queries": QUERIES,
        "passes": {"warmup": 1, "timed": PASSES - 1},
    }
    (out / "probe_latency.json").write_text(json.dumps(meta, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
