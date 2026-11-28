"""A1/A2's common final checkpoint (harness side).

Each seed's stream ends at its own last visible query count, so a row scored there has only that
seed and no interval. The common final checkpoint of a stream is the smallest of the seeds' last
visible query counts: every seed reaches it, so its rows pool over seeds. It is scored by running
A1 (and A2) again on the cached traces, stopping at that count; nothing is simulated again. The
per-seed final rows stay, labelled as single-seed.

    python -m rangesse.attacks.a1final [--out results/attacks] [--workers 3]

updates a finished run's A1/A2 CSVs, summaries and metadata in place. The run's own rows come
from its task results, so they keep their types; the attack's per-index time cap (wall-clock)
can cap a different set of indexes than the original run, which the metadata reports.
"""

from __future__ import annotations

import argparse
import json
import multiprocessing
import time
from collections.abc import Sequence
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from rangesse.attacks import runner
from rangesse.attacks.prior import A2Prior

STREAM_KEY = ("workload", "fetch_policy", "variant")


def finals(a1_rows: Sequence[dict[str, Any]]) -> dict[tuple[Any, ...], dict[int, int]]:
    """Each stream's last visible query count, per seed (the largest A1 checkpoint)."""
    out: dict[tuple[Any, ...], dict[int, int]] = {}
    for r in a1_rows:
        per = out.setdefault(tuple(r[k] for k in STREAM_KEY), {})
        per[r["seed"]] = max(per.get(r["seed"], 0), r["queries"])
    return out


def common_counts(
    a1_rows: Sequence[dict[str, Any]], seeds: Sequence[int]
) -> dict[tuple[Any, ...], int]:
    """The common final checkpoint of each stream: the smallest of its seeds' last counts."""
    out = {}
    for stream, per in finals(a1_rows).items():
        if sorted(per) != sorted(seeds):
            raise ValueError(f"stream {stream} has seeds {sorted(per)}, expected {list(seeds)}")
        out[stream] = min(per.values())
    return out


def priors_from(meta: dict[str, Any]) -> dict[tuple[str, str], A2Prior]:
    """The A2 priors a seed was given, rebuilt from the run's metadata (every field is there)."""
    out = {}
    for name, entry in meta.items():
        wl, kind = name.rsplit("/", 1)
        fields: dict[str, Any] = {
            k: tuple(v) if isinstance(v, list) else v for k, v in entry["granted"].items()
        }
        out[(wl, kind)] = A2Prior(**fields)
    return out


def _seed(job: tuple[Any, ...]) -> dict[str, Any]:
    """Worker: one seed's streams, scored at the common final checkpoint (and at ``verify``,
    a checkpoint the run already scored, to check the rerun reproduces it)."""
    profile, seed, folder, priors_meta, counts, verify, last = job
    p = runner.PROFILES[profile]
    priors = priors_from(priors_meta)
    a1_rows, a2_rows, capped, mismatched_last = [], [], {}, []
    for s in runner.a1_streams(p, seed):
        stream = (runner.stream_workload(p, s), s.fetch_policy, runner._variant(s))
        common = counts[stream]
        points = sorted({common, *([verify[stream]] if verify.get(stream) else [])})
        got = runner.a1a2_stream(p, seed, s, Path(folder), priors, points)
        if got["visible"] != last[stream]:
            mismatched_last.append([*stream, got["visible"], last[stream]])
        for r in got["A1"] + got["A2"]:
            r["checkpoint"] = runner.COMMON_FINAL if r["queries"] == common else "verify"
        a1_rows += got["A1"]
        a2_rows += got["A2"]
        if got["capped"]:
            capped[s.name] = got["capped"]
        runner.progress(f"  common final seed {seed} {s.name}: {common} of {got['visible']}")
    return {"A1": a1_rows, "A2": a2_rows, "capped": capped, "visible_mismatch": mismatched_last}


def _strip(r: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in r.items() if k not in ("checkpoint",)}


def reproduction_diffs(
    run_rows: Sequence[dict[str, Any]], rerun_rows: Sequence[dict[str, Any]]
) -> list[dict[str, Any]]:
    """The rerun rows (at a fixed checkpoint) that are not, value for value, one of the run's
    own fixed-checkpoint rows; each is identified by its setting columns."""
    old = {
        json.dumps(_strip(r), sort_keys=True, default=str)
        for r in run_rows
        if r.get("checkpoint", runner.FIXED) == runner.FIXED
    }
    ident = ("seed", *STREAM_KEY, "queries", "estimator", "prior", "orientation", "scope")
    return [
        {k: r.get(k) for k in ident if k in r}
        for r in rerun_rows
        if json.dumps(_strip(r), sort_keys=True, default=str) not in old
    ]


def add_common_final(
    p: runner.Profile,
    rows: dict[str, list[dict[str, Any]]],
    priors_meta: dict[str, Any],
    trace_folders: dict[int, Path],
    workers: int,
) -> dict[str, Any]:
    """Label the run's A1/A2 rows, append the common final rows, and return the metadata
    (counts per stream, the reproduction check, indexes capped in the rerun)."""
    a1_rows, a2_rows = rows["A1"], rows["A2"]
    runner.label_checkpoints(p, a1_rows)
    runner.label_checkpoints(p, a2_rows)
    seeds = list(p.a1_seeds)
    counts = common_counts(a1_rows, seeds)
    per_seed = finals(a1_rows)
    # Reproduction check: the largest fixed checkpoint below the common count, per stream
    verify = {
        st: max((c for c in p.a1_checkpoints if c < n), default=None) for st, n in counts.items()
    }
    jobs = [
        (p.name, seed, str(trace_folders[seed]), priors_meta[str(seed)], counts, verify,
         {st: per[seed] for st, per in per_seed.items()})
        for seed in seeds
    ]  # fmt: skip
    ctx = multiprocessing.get_context("forkserver")
    with ProcessPoolExecutor(max_workers=min(workers, len(jobs)), mp_context=ctx) as pool:
        results = list(pool.map(_seed, jobs))
    rerun: dict[str, list[dict[str, Any]]] = {"A1": [], "A2": []}
    capped: dict[str, Any] = {}
    for seed, res in zip(seeds, results, strict=True):
        for name in ("A1", "A2"):
            rerun[name] += [r for r in res[name] if r["checkpoint"] == "verify"]
            rows[name] += [r for r in res[name] if r["checkpoint"] != "verify"]
        if res["capped"]:
            capped[str(seed)] = res["capped"]
    checked = {name: len(rerun[name]) for name in rerun}
    differ = {name: reproduction_diffs(rows[name], rerun[name]) for name in rerun}
    mismatch = [m for res in results for m in res["visible_mismatch"]]
    if mismatch:
        raise RuntimeError(f"cached traces disagree with the run's last counts: {mismatch}")
    return {
        "common_final": {
            "rule": "per stream, the smallest of the seeds' last visible query counts; rows "
            f"labelled checkpoint={runner.COMMON_FINAL!r}. Each seed's own last count stays, "
            f"labelled {runner.SINGLE_SEED!r} (one seed, no interval).",
            "counts": {"/".join(map(str, st)): n for st, n in sorted(counts.items())},
            "per_seed_last": {
                "/".join(map(str, st)): {str(s): n for s, n in sorted(per.items())}
                for st, per in sorted(per_seed.items())
            },
            "reproduction_check": {
                "what": "the rerun also scored the largest fixed checkpoint below each common "
                "count; these rows must equal the run's own rows",
                "rows_checked": checked,
                "rows_differing": differ,
            },
            "rerun_capped": capped,
            "scored": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "git_commit": runner.git_commit(),
        }
    }


def _a1_task_rows(store: Path, seeds: Sequence[int]) -> dict[str, list[dict[str, Any]]]:
    rows: dict[str, list[dict[str, Any]]] = {"A1": [], "A2": []}
    for seed in seeds:
        found = sorted(store.glob(f"A1_{seed}_None_*.json"))
        if len(found) != 1:
            raise SystemExit(f"expected one A1 task result for seed {seed}, found {found}")
        data = json.loads(found[0].read_text())
        rows["A1"] += data["A1"]
        rows["A2"] += data["A2"]
    return rows


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", default="results/attacks")
    ap.add_argument("--traces", help="trace cache (default OUT/traces)")
    ap.add_argument("--workers", type=int, default=3)
    args = ap.parse_args(argv)
    out = Path(args.out)
    traces = Path(args.traces) if args.traces else out / "traces"
    a1meta = json.loads((out / "A1.json").read_text())
    if "common_final" in a1meta:
        raise SystemExit("A1.json already has the common final checkpoint")
    p = runner.PROFILES[a1meta["profile"]]
    rows = _a1_task_rows(out / "task_results", p.a1_seeds)
    folders = {s: traces / a1meta["traces"][f"A1A2/{s}"]["key"] for s in p.a1_seeds}
    extra = add_common_final(p, rows, a1meta["a2_priors"], folders, args.workers)
    check = extra["common_final"]["reproduction_check"]
    for name in ("A1", "A2"):
        runner.write_rows(out / f"{name}.csv", rows[name])
        runner.write_rows(out / f"{name}_summary.csv", runner.summary_of(name, rows[name]))
        meta = json.loads((out / f"{name}.json").read_text())
        meta.update(extra)
        meta["checkpoint_note"] = (
            "queries = queries the cloud saw (#83); checkpoint = 'fixed' (a fixed count), "
            "'common_final' (every seed's, see common_final) or 'final_single_seed' (one "
            "seed's own last visible query)"
        )
        (out / f"{name}.json").write_text(json.dumps(meta, indent=2, default=str) + "\n")
    runner.progress(
        f"common final checkpoint added; reproduction check: {check['rows_checked']} rows, "
        f"{sum(map(len, check['rows_differing'].values()))} differing"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
