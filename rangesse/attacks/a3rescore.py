"""Rescore A3 of a finished run from its cached traces (harness side, SPEC-QUESTION 95-97).

    python -m rangesse.attacks.a3rescore [--out results/attacks] [--workers 5]

Each A3 task's traces are read from the cache; the public calibration simulation is run again
with its seed (its road rates must equal the run's); A3 is attacked and scored again for every
(n_min, k_min) x area type x stream. The A3 and A3_balance rows replace the run's in the task
results (each marked with the rescoring commit) and in the CSVs, summaries and metadata. Nothing
else changes: vehicles per index, indexing, A6a/b/c keep the run's rows.
"""

from __future__ import annotations

import argparse
import json
import multiprocessing
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from rangesse.attacks import runner, score
from rangesse.attacks.views import load_cloud_view
from rangesse.config import Config
from rangesse.eval.trace_export import variant_label, workload_from
from rangesse.sim.simulation import SimSettings


def _task(job: tuple[str, int, str, str, str, dict[str, float]]) -> dict[str, Any]:
    profile, seed, area, folder, work, rates = job
    p = runner.PROFILES[profile]
    grid, vehicles, _seconds, delta = p.a3_main if area == "main" else p.a3_sparse
    settings = SimSettings(rows=grid, cols=grid, vehicles=vehicles, seed=seed)
    public = runner.a3_public(p, settings, seed, Path(work))
    if public["rates"] != rates:
        raise RuntimeError(f"seed {seed} {area}: calibration rates differ from the run's")
    a3_rows: list[dict[str, Any]] = []
    balance: list[dict[str, Any]] = []
    for nk in p.a3_nk:
        if (area, nk[0], nk[1]) in p.a3_skip:
            continue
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
            rows, bal, _ = runner.a3_stream_rows(
                p, seed, nk, s, labels, view, truth, public, settings
            )
            a3_rows += rows
            balance += bal
        runner.progress(f"  A3 rescored: seed {seed} {area} {nk}")
    return {"seed": seed, "area": area, "A3": a3_rows, "A3_balance": balance}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="rescore A3 from the cached traces")
    ap.add_argument("--out", default="results/attacks")
    ap.add_argument("--traces", help="trace cache (default OUT/traces)")
    ap.add_argument("--workers", type=int, default=5)
    args = ap.parse_args(argv)
    out = Path(args.out)
    traces = Path(args.traces) if args.traces else out / "traces"
    work = out / "tmp"
    work.mkdir(parents=True, exist_ok=True)
    meta = json.loads((out / "A3.json").read_text())
    p = runner.PROFILES[meta["profile"]]
    jobs = [
        (p.name, seed, area, str(traces / meta["traces"][f"A3/{seed}/{area}"]["key"]),
         str(work), meta["a3_rates"][f"{seed}/{area}"])
        for seed in p.seeds for area in ("main", "sparse")
    ]  # fmt: skip
    started = time.time()
    ctx = multiprocessing.get_context("forkserver")
    with ProcessPoolExecutor(max_workers=args.workers, mp_context=ctx) as pool:
        results = list(pool.map(_task, jobs))
    commit = runner.git_commit()
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    store = out / "task_results"
    rows: dict[str, list[dict[str, Any]]] = {"A3": [], "A3_balance": []}
    for res in results:
        found = sorted(store.glob(f"A3_{res['seed']}_{res['area']}_*.json"))
        if len(found) != 1:
            raise SystemExit(f"expected one task result for A3 {res['seed']} {res['area']}")
        data = json.loads(found[0].read_text())
        data["A3"], data["A3_balance"] = res["A3"], res["A3_balance"]
        data["meta"]["a3_rescored"] = {"git_commit": commit, "at": stamp}
        found[0].write_text(json.dumps(data, default=str))
    # The CSVs in the run's task order
    for t in runner.tasks(p, {"A1", "A3", "A6"}):
        if t[0] == "A3":
            res = next(r for r in results if r["seed"] == t[2] and r["area"] == t[3])
            rows["A3"] += res["A3"]
            rows["A3_balance"] += res["A3_balance"]
    for name, got in rows.items():
        runner.write_rows(out / f"{name}.csv", got)
        runner.write_rows(out / f"{name}_summary.csv", runner.summary_of(name, got))
        m = json.loads((out / f"{name}.json").read_text())
        m["a3_rescored"] = {
            "git_commit": commit,
            "at": stamp,
            "seconds": round(time.time() - started, 1),
            "what": "A3 per SPEC-QUESTION 95-97: fitted baseline P(speeding | road, m); no "
            "confident negatives; every index that held the area's records for W, each scored "
            "on its own evidence, combined by presence overlap; upper bound beside it",
        }
        (out / f"{name}.json").write_text(json.dumps(m, indent=2, default=str) + "\n")
    runner.progress(f"A3 rescored in {(time.time() - started) / 60:.1f} min")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
