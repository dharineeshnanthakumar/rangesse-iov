"""Consistency check of a finished attack run (harness side).

    python -m rangesse.attacks.consistency [--out results/attacks] [--traces DIR]

Checks, against the run's manifest (the metadata in each attack's JSON: profile settings, seeds,
git commit, trace manifests):
- every attack's JSON names the same run (start time, commit, settings, trace mode);
- every task the profile plans has its result, under the key the runner gives it at the run's
  commit (the task, the settings and the package source at that commit), and no other;
- every expected (attack, setting, seed) row is there: each attack's settings are the profile's
  grid, every setting has every seed, A1/A2 have every fixed checkpoint up to each stream's
  last visible query;
- each attack's CSV holds exactly the task results' rows, and its summary is what the rows
  give (rows added afterwards for A1/A2's common final checkpoint are checked to cover every
  stream, seed and A2 combination);
- every trace the results name is in the cache with a matching manifest: same key, the run's
  commit, a clean tree, the run's trace mode, and the generator fingerprint of the source at
  that commit, and the key recomputes from the manifest's description;
- every task has its time in task_seconds.json; the memory log has no low-memory stop.

It prints one line per check and writes OUT/consistency.json; the exit status is 0 only when
every check passes.
"""

from __future__ import annotations

import argparse
import csv
import fnmatch
import hashlib
import json
import math
import subprocess
import sys
from collections import Counter
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from rangesse.attacks import cache, runner

ATTACKS = tuple(runner.SUMMARY_KEYS)


def _git(*args: str) -> bytes:
    return subprocess.run(  # noqa: S603 - fixed git arguments
        ["git", *args],  # noqa: S607
        cwd=cache.PACKAGE.parent,
        capture_output=True,
        check=True,
    ).stdout


def source_at(commit: str) -> dict[str, bytes]:
    """The package's .py files at ``commit``, by path relative to the package."""
    names = _git("ls-tree", "-r", "--name-only", commit, "--", "rangesse").decode().split()
    return {n.removeprefix("rangesse/"): _git("show", f"{commit}:{n}") for n in names
            if n.endswith(".py")}  # fmt: skip


def _ordered(sources: dict[str, bytes]) -> list[str]:
    return sorted(sources, key=lambda rel: rel.split("/"))  # pathlib's order


def task_key_at(task: Sequence[Any], settings: dict[str, Any], sources: dict[str, bytes]) -> str:
    """runner.task_key as it was computed with ``sources`` and the run's profile settings."""
    kind, _profile, seed, extra = task
    h = hashlib.sha256()
    h.update(json.dumps([kind, seed, extra, settings], default=str).encode())
    for rel in _ordered(sources):
        h.update(rel.encode())
        h.update(sources[rel])
    return f"{kind}_{seed}_{extra}_{h.hexdigest()[:16]}"


def fingerprint_at(sources: dict[str, bytes]) -> str:
    """cache.generator_fingerprint as it was computed with ``sources``."""
    h = hashlib.sha256()
    for pattern in cache.GENERATOR:
        depth = pattern.count("/")
        for rel in sorted(
            (r for r in sources if r.count("/") == depth and fnmatch.fnmatchcase(r, pattern)),
            key=lambda r: r.split("/"),
        ):
            h.update(rel.encode())
            h.update(sources[rel])
    return h.hexdigest()


def _profile(settings: dict[str, Any]) -> runner.Profile:
    def tup(v: Any) -> Any:
        return tuple(tup(x) for x in v) if isinstance(v, list) else v

    return runner.Profile(**{k: tup(v) for k, v in settings.items()})


def _norm(row: dict[str, Any]) -> str:
    """A row as its CSV writes it, without empty cells, for comparing as a multiset."""
    out = {}
    for k, v in row.items():
        v = runner._fmt(v)
        text = "" if v is None else str(v)
        if text != "":
            out[k] = text
    return json.dumps(out, sort_keys=True)


def same_summary(written: Sequence[dict[str, str]], want: Sequence[dict[str, Any]]) -> bool:
    """A summary CSV equals the summary the rows give: the same rows (by their text columns)
    and every number equal to the CSV's 6-decimal rounding (rows read back from a CSV are
    rounded too, and an interval multiplies that rounding by t, so numbers match to 5e-5)."""

    def split(row: dict[str, Any]) -> tuple[str, dict[str, float]]:
        text, nums = {}, {}
        for k, v in row.items():
            v = runner._fmt(v)
            if v is None or v == "":
                continue
            try:
                nums[k] = float(v)
            except (TypeError, ValueError):
                text[k] = str(v)
        return json.dumps(text, sort_keys=True), nums

    a = sorted((split(r) for r in written), key=lambda x: (x[0], sorted(x[1].items())))
    b = sorted((split(r) for r in want), key=lambda x: (x[0], sorted(x[1].items())))
    if len(a) != len(b):
        return False
    by_a: dict[str, list[dict[str, float]]] = {}
    for t, n in a:
        by_a.setdefault(t, []).append(n)
    for t, n in b:
        cands = by_a.get(t, [])
        hit = next((c for c in cands if c.keys() == n.keys() and all(
            math.isclose(c[k], n[k], rel_tol=1e-5, abs_tol=5e-5) for k in n)), None)  # fmt: skip
        if hit is None:
            return False
        cands.remove(hit)
    return True


def _read_csv(path: Path) -> list[dict[str, str]]:
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


class Report:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []

    def add(self, name: str, problems: Iterable[str], detail: str = "") -> None:
        found = list(problems)
        self.checks.append({"check": name, "ok": not found, "detail": detail,
                            "problems": found[:20], "problem_count": len(found)})  # fmt: skip

    @property
    def ok(self) -> bool:
        return all(c["ok"] for c in self.checks)


def _expected_a1_settings(p: runner.Profile) -> set[tuple[str, str, str]]:
    out = {(wl, pol, "main") for wl in p.a1_workloads for pol in runner.POLICIES}
    for wl in p.a1_variant_workloads:
        out |= {(wl, "live_only", "no_past_windows"), (wl, "all_l2", "scoped_route")}
    return out


def working_tree_source() -> dict[str, bytes]:
    """The package's .py files as they are on disk (for checking a run made from them)."""
    return {str(f.relative_to(cache.PACKAGE)): f.read_bytes() for f in cache.PACKAGE.rglob("*.py")}


def check(
    out: Path, traces: Path, sources: dict[str, bytes] | None = None, clean_git: bool = True
) -> Report:
    """Run every check. ``sources`` defaults to the package at the run's commit; with
    ``clean_git`` false, a trace made from an uncommitted tree is accepted (tests)."""
    rep = Report()
    metas = {a: json.loads((out / f"{a}.json").read_text()) for a in ATTACKS}
    run = metas["A1"]
    same = ("started", "git_commit", "settings", "profile", "trace_mode")
    rep.add(
        "one run: every attack's JSON names the same run",
        [f"{a}.{k} differs" for a, m in metas.items() for k in same if m.get(k) != run.get(k)],
        f"started {run['started']}, commit {str(run['git_commit'])[:7]}, profile {run['profile']}, "
        f"trace mode {run['trace_mode']}",
    )
    commit, settings = run["git_commit"], run["settings"]
    p = _profile(settings)
    if sources is None:
        sources = source_at(commit)

    # Task results
    planned = runner.tasks(p, {"A1", "A3", "A6"})
    store = out / "task_results"
    files = {f.stem for f in store.glob("*.json")}
    keys = {tuple(t): task_key_at(t, settings, sources) for t in planned}
    missing = [f"{t[0]}/{t[2]}/{t[3]}: no result {k}" for t, k in keys.items() if k not in files]
    extra = sorted(files - set(keys.values()))
    rep.add(
        "task results: every planned task has its result under its key at the run's commit",
        missing + [f"unexpected result {e}" for e in extra],
        f"{len(planned)} tasks planned, {len(files)} results",
    )
    results = {t: json.loads((store / f"{k}.json").read_text()) for t, k in keys.items()
               if k in files}  # fmt: skip
    rows: dict[str, list[dict[str, Any]]] = {a: [] for a in ATTACKS}
    for t in planned:
        for a in ATTACKS:
            rows[a] += results.get(t, {}).get(a, [])

    # Expected rows: settings grid x seeds
    problems: list[str] = []
    a1_seeds, seeds = set(p.a1_seeds), set(p.seeds)
    expected_streams = _expected_a1_settings(p)
    for a in ("A1", "A2", "A1_ownership"):
        by: dict[tuple[Any, ...], set[int]] = {}
        for r in rows[a]:
            by.setdefault((r["workload"], r["fetch_policy"], r["variant"]), set()).add(r["seed"])
        want = expected_streams if a != "A2" else {s for s in expected_streams if s[2] == "main"}
        if set(by) != want:
            problems.append(f"{a}: streams {sorted(set(by) ^ want)} differ from the profile's")
        problems += [f"{a} {k}: seeds {sorted(v)}" for k, v in by.items() if v != a1_seeds]
    last: dict[tuple[Any, ...], int] = {}
    for r in rows["A1"]:
        k = (r["seed"], r["workload"], r["fetch_policy"], r["variant"])
        last[k] = max(last.get(k, 0), r["queries"])
    for name in ("A1", "A2"):
        per: dict[tuple[Any, ...], Counter[int]] = {}
        for r in rows[name]:
            per.setdefault((r["seed"], r["workload"], r["fetch_policy"], r["variant"]), Counter())[
                r["queries"]
            ] += 1
        for k, got in per.items():
            want_q = {c for c in p.a1_checkpoints if c <= last[k]} | {last[k]}
            if set(got) != want_q:
                problems.append(f"{name} {k}: checkpoints {sorted(set(got) ^ want_q)} differ")
            if len(set(got.values())) != 1:
                problems.append(f"{name} {k}: rows per checkpoint vary {dict(got)}")
    a2_per = {
        n for k, c in Counter(
            (r["seed"], r["workload"], r["fetch_policy"], r["queries"]) for r in rows["A2"]
        ).items() for n in [c]
    }  # fmt: skip
    if len(a2_per) != 1:
        problems.append(f"A2: rows per (seed, stream, checkpoint) vary: {sorted(a2_per)}")
    areas = ("main", "sparse")
    skipped = {(a, n, k) for a, n, k in p.a3_skip}
    attacked = {(n, k, a) for n, k in p.a3_nk for a in areas if (a, n, k) not in skipped}
    for a in ("A3", "A3_balance"):
        keys_a = runner.SUMMARY_KEYS[a]
        by_setting: dict[tuple[Any, ...], set[int]] = {}
        for r in rows[a]:
            by_setting.setdefault(tuple(r[c] for c in keys_a), set()).add(r["seed"])
        got_nk = {s[:3] for s in by_setting}
        if got_nk != attacked:
            problems.append(f"{a}: (n_min, k_min, area) {sorted(got_nk ^ attacked)} differ")
        rest = {s[3:] for s in by_setting}
        for nk in got_nk:
            if {s[3:] for s in by_setting if s[:3] == nk} != rest:
                problems.append(f"{a} {nk}: not the full workload/stream/definition grid")
        problems += [f"{a} {s}: seeds {sorted(v)}" for s, v in by_setting.items() if v != seeds]
    every_nk = {(n, k, a) for n, k in p.a3_nk for a in areas}
    for a in ("A3_indexing", "A3_vehicles_per_index"):
        by_nk: dict[tuple[Any, ...], set[int]] = {}
        for r in rows[a]:
            by_nk.setdefault((r["n_min"], r["k_min"], r["area_type"]), set()).add(r["seed"])
        if set(by_nk) != every_nk:
            problems.append(f"{a}: (n_min, k_min, area) {sorted(set(by_nk) ^ every_nk)} differ")
        problems += [f"{a} {s}: seeds {sorted(v)}" for s, v in by_nk.items() if v != seeds]
    for r in rows["A3_indexing"]:
        want_reason = (
            "too few indexes" if (r["area_type"], r["n_min"], r["k_min"]) in skipped else ""
        )
        if r["reason"] != want_reason or r["attacked"] != (not want_reason):
            problems.append(f"A3_indexing {r['n_min'], r['k_min'], r['area_type']}: reason")
    rsus = set(range(1, p.a3_main[0] ** 2 + 1))
    for a, keys_a in (("A6a", ("rsu_id", "estimator")),
                      ("A6b", ("rsu_id", "workload", "fetch_policy"))):  # fmt: skip
        by_s: dict[tuple[Any, ...], set[int]] = {}
        for r in rows[a]:
            by_s.setdefault(tuple(r[c] for c in keys_a), set()).add(r["seed"])
        if {s[0] for s in by_s} != rsus:
            problems.append(f"{a}: RSUs {sorted({s[0] for s in by_s} ^ rsus)} differ")
        problems += [f"{a} {s}: seeds {sorted(v)}" for s, v in by_s.items() if v != seeds]
    fleets: dict[int, list[int]] = {}
    for r in rows["A6c"]:
        fleets.setdefault(r["vehicles"], []).append(r["seed"])
    if set(fleets) != set(p.a6c_fleets):
        problems.append(f"A6c: fleets {sorted(fleets)} vs {list(p.a6c_fleets)}")
    problems += [
        f"A6c {f}: seeds {sorted(v)}" for f, v in fleets.items() if sorted(v) != sorted(seeds)
    ]
    rep.add(
        "expected rows: every (attack, setting, seed) is there",
        problems,
        f"A1/A2 seeds {sorted(a1_seeds)}, others {sorted(seeds)}; "
        + ", ".join(f"{a} {len(rows[a])}" for a in ATTACKS),
    )

    # CSVs and summaries
    problems = []
    extra_a1: dict[str, list[dict[str, str]]] = {}
    for a in ATTACKS:
        csv_rows = _read_csv(out / f"{a}.csv")
        added = [r for r in csv_rows if r.get("checkpoint") == runner.COMMON_FINAL]
        extra_a1[a] = added
        own = [{k: v for k, v in r.items() if k != "checkpoint"} for r in csv_rows
               if r.get("checkpoint") != runner.COMMON_FINAL]  # fmt: skip
        if Counter(map(_norm, own)) != Counter(map(_norm, rows[a])):
            problems.append(f"{a}.csv: rows differ from the task results")
        summary = _read_csv(out / f"{a}_summary.csv")
        if a in ("A1", "A2") and added:
            continue  # checked with the added rows, below
        if a in ("A1", "A2") and not (csv_rows and "checkpoint" in csv_rows[0]):
            # as the run wrote it, before checkpoint labels
            keys_a = tuple(k for k in runner.SUMMARY_KEYS[a] if k != "checkpoint")
            want_summary = runner.summarise(rows[a], keys_a)
        else:
            labelled = [dict(r) for r in rows[a]]
            if a in ("A1", "A2"):
                runner.label_checkpoints(p, labelled)
            want_summary = runner.summary_of(a, labelled)
        if not same_summary(summary, want_summary):
            problems.append(f"{a}_summary.csv: not what the rows give")
    rep.add("CSVs and summaries match the task results", problems)
    if extra_a1["A1"]:
        rep.add("A1/A2 common final checkpoint", _check_common_final(out, p, rows, extra_a1))

    # Traces
    problems = []
    fp = fingerprint_at(sources)
    named: dict[str, dict[str, Any]] = {}
    for m in metas.values():
        named.update(m.get("traces", {}))
    for t in results.values():
        named.update(t["meta"].get("traces", {}))
    want_traces = {f"A1A2/{s}" for s in p.a1_seeds} | {
        f"A3/{s}/{a}" for s in p.seeds for a in areas
    } | {f"A6c/{t[2]}/{t[3]}" for t in planned if t[0] == "A6c"}  # fmt: skip
    if set(named) != want_traces:
        problems.append(f"traces named {sorted(set(named) ^ want_traces)} differ from the plan")
    for name, man in sorted(named.items()):
        folder = traces / man["key"]
        if not (folder / cache.MANIFEST).exists():
            problems.append(f"{name}: trace {man['key']} not in the cache")
            continue
        disk = cache.manifest(folder)
        if disk != man:
            problems.append(f"{name}: cached manifest differs from the results' copy")
        if clean_git and (disk["git_commit"] != commit or disk["git_dirty"]):
            problems.append(f"{name}: made at {disk['git_commit']} dirty={disk['git_dirty']}")
        if disk["mode"] != p.mode:
            problems.append(f"{name}: mode {disk['mode']}")
        if disk["generator_fingerprint"] != fp:
            problems.append(
                f"{name}: generator fingerprint differs from the source at {str(commit)[:7]}"
            )
        body = json.dumps({"spec": disk["spec"], "generator": fp}, sort_keys=True, default=str)
        if hashlib.sha256(body.encode()).hexdigest()[:20] != man["key"]:
            problems.append(f"{name}: key does not recompute from its description")
    rep.add("traces: every named trace is cached with a matching manifest", problems,
            f"{len(named)} traces")  # fmt: skip

    # Task times and memory log
    seconds = json.loads((out / "task_seconds.json").read_text())
    want_s = {f"{t[0]}/{t[2]}/{t[3]}" for t in planned}
    mem = out / "logs" / "full.mem"
    low = (
        [line for line in mem.read_text().splitlines() if "LOW MEMORY" in line]
        if mem.exists()
        else []
    )
    rep.add(
        "task times and memory log",
        [f"task_seconds: {sorted(want_s ^ set(seconds))} differ"] * (set(seconds) != want_s)
        + [f"memory log: {line}" for line in low],
        f"{len(seconds)} task times; "
        + (f"{sum(1 for _ in mem.open())} memory samples" if mem.exists() else "no memory log"),
    )
    return rep


def _check_common_final(
    out: Path,
    p: runner.Profile,
    rows: dict[str, list[dict[str, Any]]],
    added: dict[str, list[dict[str, str]]],
) -> list[str]:
    """The added common final rows cover every stream x seed (and A2 combination), at the
    smallest of the seeds' last counts, and the summaries are what all the rows give."""
    from rangesse.attacks import a1final

    problems = []
    counts = a1final.common_counts(rows["A1"], p.a1_seeds)
    for name in ("A1", "A2"):
        have = Counter(
            (int(r["seed"]), r["workload"], r["fetch_policy"], r["variant"], int(r["queries"]))
            for r in added[name]
        )
        base = Counter(
            (r["seed"], r["workload"], r["fetch_policy"], r["variant"])
            for r in rows[name]
            if r["queries"] == min(c for c in p.a1_checkpoints)
        )  # rows per stream and seed at one checkpoint
        for (seed, *stream), n in base.items():
            k = (seed, *stream, counts[tuple(stream)])
            if have.get(k) != n:
                problems.append(f"{name} {k}: {have.get(k, 0)} common final rows, expected {n}")
        if sum(have.values()) != sum(base.values()):
            problems.append(
                f"{name}: {sum(have.values())} common final rows, {sum(base.values())} expected"
            )
        summary = _read_csv(out / f"{name}_summary.csv")
        own = [dict(r) for r in rows[name]]
        runner.label_checkpoints(p, own)
        # a blank cell is a NaN the CSV wrote empty
        typed = own + [{k: _typed(v) for k, v in r.items()} for r in added[name]]
        if not same_summary(summary, runner.summary_of(name, typed)):
            problems.append(f"{name}_summary.csv: not what the rows give")
        groups = {r["queries"] for r in summary if r.get("checkpoint") == runner.COMMON_FINAL}
        if not groups:
            problems.append(f"{name}_summary.csv: no common final rows")
        for r in summary:
            if r.get("checkpoint") == runner.COMMON_FINAL and r["seeds"] != str(len(p.a1_seeds)):
                problems.append(f"{name}_summary.csv: a common final row has {r['seeds']} seeds")
    return problems


def _typed(v: str) -> Any:
    if v == "":
        return math.nan
    for conv in (int, float):
        try:
            return conv(v)
        except ValueError:
            pass
    return {"True": True, "False": False}.get(v, v)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="consistency check of a finished attack run")
    ap.add_argument("--out", default="results/attacks")
    ap.add_argument("--traces", help="trace cache (default OUT/traces)")
    args = ap.parse_args(argv)
    out = Path(args.out)
    rep = check(out, Path(args.traces) if args.traces else out / "traces")
    for c in rep.checks:
        print(
            f"{'PASS' if c['ok'] else 'FAIL'}  {c['check']}"
            + (f"  ({c['detail']})" if c["detail"] else "")
        )
        for prob in c["problems"]:
            print(f"      - {prob}")
    print("consistency:", "PASS" if rep.ok else "FAIL")
    (out / "consistency.json").write_text(
        json.dumps({"ok": rep.ok, "checks": rep.checks}, indent=1) + "\n"
    )
    return 0 if rep.ok else 1


if __name__ == "__main__":
    sys.exit(main())
