"""Rescore A3 of a finished run from its cached traces (harness side, SPEC-QUESTION 95-97).

    python -m rangesse.attacks.a3rescore [--out results/attacks] [--workers 5] [--deadline HH:MM]

Each A3 task's traces are read from the cache; the public calibration simulation is run again
with its seed (its road rates must equal the run's); A3 is attacked and scored again for every
(n_min, k_min) x area type x stream. Settings run sparse first, then main; each (area type,
(n_min, k_min)) is written to OUT/a3_rescore/ as soon as all its seeds finish (a rerun skips
those), and at the deadline the rest are listed as not rescored. The A3 and A3_balance rows
replace the run's in the CSVs, summaries and metadata, and in the task results when every
setting was rescored. Nothing else changes: vehicles per index, indexing, A6a/b/c keep the
run's rows.
"""

from __future__ import annotations

import argparse
import json
import multiprocessing
import time
from collections.abc import Sequence
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from pathlib import Path
from typing import Any

from rangesse.attacks import runner, score
from rangesse.attacks.views import load_cloud_view
from rangesse.config import Config
from rangesse.eval.trace_export import variant_label, workload_from
from rangesse.sim.simulation import SimSettings


def _task(job: tuple[str, int, str, tuple[int, int], str, str, dict[str, float]]) -> dict[str, Any]:
    """Worker: one (seed, area type, (n_min, k_min)), every stream."""
    profile, seed, area, nk, folder, work, rates = job
    p = runner.PROFILES[profile]
    grid, vehicles, _seconds, delta = p.a3_main if area == "main" else p.a3_sparse
    settings = SimSettings(rows=grid, cols=grid, vehicles=vehicles, seed=seed)
    public = runner.a3_public(p, settings, seed, Path(work))
    if public["rates"] != rates:
        raise RuntimeError(f"seed {seed} {area}: calibration rates differ from the run's")
    a3_rows: list[dict[str, Any]] = []
    balance: list[dict[str, Any]] = []
    cfg = Config(n_min=nk[0], k_min=nk[1], delta_s=delta, b_max=max(Config().b_max, nk[0]))
    setting = {"seed": seed, "n_min": nk[0], "k_min": nk[1], "area_type": area}
    for s in runner.a3_streams(p, seed):
        assert s.workload is not None
        base = Path(folder) / variant_label(cfg) / s.name
        view = load_cloud_view(base / "adversary" / "cloud")
        if not view.queries:
            continue
        truth = score.load_ground_truth(base / "ground_truth")
        wl = next(
            w for w in p.a3_workloads
            if workload_from(w, 1, 0, 256).name == s.workload.name
        )  # fmt: skip
        labels = {**setting, "workload": wl, "fetch_policy": s.fetch_policy,
                  "variant": runner._variant(s)}  # fmt: skip
        rows, bal, _ = runner.a3_stream_rows(p, seed, nk, s, labels, view, truth, public, settings)
        a3_rows += rows
        balance += bal
    runner.progress(f"  A3 rescored: seed {seed} {area} {nk}")
    return {"seed": seed, "area": area, "nk": list(nk), "A3": a3_rows, "A3_balance": balance}


def settings_order(p: runner.Profile) -> list[tuple[str, tuple[int, int]]]:
    """The attacked (area type, (n_min, k_min)) settings, sparse first, then main."""
    return [
        (area, nk) for area in ("sparse", "main") for nk in p.a3_nk
        if (area, nk[0], nk[1]) not in p.a3_skip
    ]  # fmt: skip


def setting_file(folder: Path, area: str, nk: Sequence[int]) -> Path:
    return folder / f"{area}_{nk[0]}_{nk[1]}.json"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="rescore A3 from the cached traces")
    ap.add_argument("--out", default="results/attacks")
    ap.add_argument("--traces", help="trace cache (default OUT/traces)")
    ap.add_argument("--workers", type=int, default=5)
    ap.add_argument("--deadline", help="HH:MM local time: stop then, keeping what finished")
    args = ap.parse_args(argv)
    out = Path(args.out)
    traces = Path(args.traces) if args.traces else out / "traces"
    work = out / "tmp"
    done_dir = out / "a3_rescore"  # one file per (area type, (n_min, k_min)), when it finishes
    done_dir.mkdir(parents=True, exist_ok=True)
    meta = json.loads((out / "A3.json").read_text())
    p = runner.PROFILES[meta["profile"]]
    order = settings_order(p)
    deadline = None
    if args.deadline:
        hh, mm = map(int, args.deadline.split(":"))
        now = time.localtime()
        deadline = time.mktime((*now[:3], hh, mm, 0, 0, 0, -1))
        if deadline < time.time():
            deadline += 86400
    jobs = [
        (p.name, seed, area, nk, str(traces / meta["traces"][f"A3/{seed}/{area}"]["key"]),
         str(work / f"{area}_{nk[0]}_{nk[1]}_{seed}"), meta["a3_rates"][f"{seed}/{area}"])
        for area, nk in order for seed in p.seeds
        if not setting_file(done_dir, area, nk).exists()
    ]  # fmt: skip
    started = time.time()
    commit = runner.git_commit()
    got: dict[tuple[str, tuple[int, int]], dict[int, dict[str, Any]]] = {}
    ctx = multiprocessing.get_context("forkserver")
    pool = ProcessPoolExecutor(max_workers=args.workers, mp_context=ctx)
    futures = {pool.submit(_task, j): j for j in jobs}  # submitted in order: sparse first
    pending = set(futures)
    timed_out = False
    try:
        while pending:
            left = None if deadline is None else max(0.0, deadline - time.time())
            done, pending = wait(pending, timeout=left, return_when=FIRST_COMPLETED)
            if not done:
                timed_out = True
                break
            for f in done:
                res = f.result()
                key = (res["area"], tuple(res["nk"]))
                got.setdefault(key, {})[res["seed"]] = res
                if len(got[key]) == len(p.seeds):
                    setting_file(done_dir, *key).write_text(json.dumps({
                        "area_type": key[0], "nk": list(key[1]), "git_commit": commit,
                        "at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                        "seconds_since_start": round(time.time() - started, 1),
                        "seeds": {str(sd): got[key][sd] for sd in sorted(got[key])},
                    }, default=str))  # fmt: skip
                    runner.progress(f"A3 setting written: {key[0]} {key[1]}")
    finally:
        if timed_out:
            for f in pending:
                f.cancel()
            for proc in list(getattr(pool, "_processes", {}).values()):
                proc.terminate()
            pool.shutdown(wait=False, cancel_futures=True)
        else:
            pool.shutdown()
    assemble(out, p, meta, done_dir, commit, round(time.time() - started, 1), timed_out)
    return 0


def assemble(
    out: Path,
    p: runner.Profile,
    meta: dict[str, Any],
    done_dir: Path,
    commit: str | None,
    seconds: float,
    timed_out: bool,
) -> None:
    """Rebuild A3.csv / A3_balance.csv (and summaries, metadata) from the settings that were
    rescored; the others are listed as not rescored. The task results get the new rows only
    when every setting was rescored."""
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    order = settings_order(p)
    files = {key: setting_file(done_dir, *key) for key in order}
    loaded = {key: json.loads(f.read_text())["seeds"] for key, f in files.items() if f.exists()}
    not_rescored = [f"{a} ({nk[0]}, {nk[1]})" for a, nk in order if (a, nk) not in loaded]
    rows: dict[str, list[dict[str, Any]]] = {"A3": [], "A3_balance": []}
    for t in runner.tasks(p, {"A1", "A3", "A6"}):  # the run's task order
        if t[0] != "A3":
            continue
        _, _, seed, area = t[:4]
        for nk in p.a3_nk:
            res = loaded.get((area, nk), {}).get(str(seed))
            if res:
                rows["A3"] += res["A3"]
                rows["A3_balance"] += res["A3_balance"]
    if not not_rescored:
        store = out / "task_results"
        for seed in p.seeds:
            for area in ("main", "sparse"):
                found = sorted(store.glob(f"A3_{seed}_{area}_*.json"))
                if len(found) != 1:
                    raise SystemExit(f"expected one task result for A3 {seed} {area}")
                data = json.loads(found[0].read_text())
                parts = [loaded[(area, nk)][str(seed)] for nk in p.a3_nk if (area, nk) in loaded]
                data["A3"] = [r for x in parts for r in x["A3"]]
                data["A3_balance"] = [r for x in parts for r in x["A3_balance"]]
                data["meta"]["a3_rescored"] = {"git_commit": commit, "at": stamp}
                found[0].write_text(json.dumps(data, default=str))
    for name, got in rows.items():
        runner.write_rows(out / f"{name}.csv", got)
        runner.write_rows(out / f"{name}_summary.csv", runner.summary_of(name, got))
        m = json.loads((out / f"{name}.json").read_text())
        m["a3_rescored"] = {
            "git_commit": commit,
            "at": stamp,
            "seconds": seconds,
            "stopped_at_deadline": timed_out,
            "rescored": [f"{a} ({nk[0]}, {nk[1]})" for a, nk in order if (a, nk) in loaded],
            "not_rescored": not_rescored,
            "task_results_updated": not not_rescored,
            "what": "A3 per SPEC-QUESTION 95-97: fitted baseline P(speeding | road, m); no "
            "confident negatives; every index that held the area's records for W, each scored "
            "on its own evidence, combined by presence overlap; upper bound beside it. Rows "
            "only for the rescored settings.",
        }
        (out / f"{name}.json").write_text(json.dumps(m, indent=2, default=str) + "\n")
    runner.progress(
        f"A3 rescored in {seconds / 60:.1f} min; not rescored: {not_rescored or 'none'}"
    )


if __name__ == "__main__":
    raise SystemExit(main())
