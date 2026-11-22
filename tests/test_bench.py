"""The evaluation harness: the storage model, the instrumentation and a smoke run of --quick."""

import csv
import itertools
import json
import os
import random
from pathlib import Path

import pytest

from rangesse import crypto
from rangesse.config import Config
from rangesse.encoding import IndexTuple, Node, Op
from rangesse.eval import bench
from rangesse.eval.instrument import Probe, crypto_timer
from rangesse.eval.storage_model import I1_ENTRY_BYTES, I2_ENTRY_BYTES, i1_entries, i2_entries
from rangesse.index import build_index
from rangesse.storage.memory import MemoryStorage


@pytest.mark.parametrize("x", [2, 3, 4])
@pytest.mark.parametrize("n", [1, 2, 3, 7, 64, 65, 300, 1000])
def test_storage_model_counts_what_a_build_stores(n: int, x: int) -> None:
    gen = random.Random(n * 10 + x)
    values = [gen.randrange(256) for _ in range(n)]
    tuples = [IndexTuple(Op.INS, os.urandom(16), v, 1) for v in values]
    built = build_index(tuples, os.urandom(32), Config(x=x, i1_mode="remote"))
    assert built.i1 is not None
    assert len(built.i2) == i2_entries(n, x)
    assert len(built.i1) == i1_entries(values, 256, x)
    assert {len(lbl) + len(v) for lbl, v in built.i2} == {I2_ENTRY_BYTES}
    assert {len(lbl) + len(v) for lbl, v in built.i1} == {I1_ENTRY_BYTES}


def test_probe_counts_calls_and_items() -> None:
    probe = Probe(MemoryStorage(), cs_side=True)
    probe.put_payloads([(b"\x01" * 16, b"abc")])
    probe.get_payloads([b"\x01" * 16, b"\x02" * 16])
    stat = probe.stat("get_payloads")
    assert stat.count == 1 and stat.items_in == 2 and stat.items_out == 1 and stat.bytes_out == 3
    assert probe.seconds() > 0
    probe.reset()
    assert probe.seconds() == 0 and probe.stat("get_payloads").count == 0


def test_crypto_timer_counts_pcs_work_only_and_restores() -> None:
    original = crypto.prf
    probe = Probe(MemoryStorage(), cs_side=True)
    with crypto_timer() as clock:
        crypto.token(b"k" * 32, Node(0, 0))  # PCS-side: counted
        pcs_calls = clock.calls
        assert pcs_calls >= 1
        probe.search(b"\x00" * 16, "I2", b"\x00" * 32)  # the CS computes a label: not counted
        assert clock.calls == pcs_calls
    assert crypto.prf is original


def test_estimate_runs_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    assert bench.main(["--full", "--estimate"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["profile"] == "full" and plan["largest E1 directory n"] == 2**20


def max_n(rows: list[dict[str, str]]) -> str:
    return max((r["n"] for r in rows if r["sweep"] == "R"), key=int)


def read_rows(path: Path) -> list[dict[str, str]]:
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


def test_quick_profile_smoke(tmp_path: Path) -> None:
    """The whole --quick run: every experiment writes its CSV, metadata and summary table."""
    assert bench.main(["--quick", "--out", str(tmp_path)]) == 0
    ids = ["E1_storage", "E2_build", "E3_query", "E4_fetch", "E5_tradeoffs"]
    ids += ["E6_freshness", "E7_location", "E8_ingest"]
    summary = (tmp_path / "SUMMARY.md").read_text()
    assert "localhost" in summary
    for exp_id in ids:
        rows = read_rows(tmp_path / f"{exp_id}.csv")
        assert rows, exp_id
        meta = json.loads((tmp_path / f"{exp_id}.json").read_text())
        for key in ("environment", "configs", "seeds", "repeats", "warmup", "backends", "columns"):
            assert key in meta, (exp_id, key)
        env = meta["environment"]
        assert env["python"] and env["cpu"] and "git_commit" in env
        assert meta["repeats"] >= 5 and meta["configs"]
        assert f"## {exp_id}" in summary
    e1 = read_rows(tmp_path / "E1_storage.csv")
    assert [int(r["n"]) for r in e1][-1] == 2**20
    e3 = read_rows(tmp_path / "E3_query.csv")
    assert {r["backend"] for r in e3} == {"sqlite", "http"}
    assert {r["i1_mode"] for r in e3} == {"local", "remote"}
    assert {r["route"] for r in e3} == {"all", "scoped"}
    assert all(int(r["samples"]) >= 5 for r in e3)
    # Every E3 answer is exact; local and remote I1 (and both routes) ran the same sample
    assert all(r["correct"] == "True" for r in e3)
    assert all(float(r["mean_true_results"]) > 0 for r in e3)
    assert all(float(r["median_us_per_result"]) > 0 for r in e3)
    samples: dict[tuple[str, ...], set[str]] = {}
    for r in e3:
        samples.setdefault((r["sweep"], r["n"], r["R"], r["k"]), set()).add(r["query_sample"])
    assert all(len(s) == 1 for s in samples.values())
    assert len({next(iter(s)) for s in samples.values()}) > 1
    # The points ran in a shuffled order, and are listed in a fixed one
    order = [int(r["run_order"]) for r in e3 if r["sweep"] != "n" or r["n"] != max_n(e3)]
    assert sorted(set(order)) == list(range(len(set(order)))) and order != sorted(order)
    ran = [(r["backend"], r["i1_mode"]) for r in sorted(e3, key=lambda r: int(r["run_order"]))]
    switches = sum(a != b for a, b in itertools.pairwise(ran))
    assert switches > 3  # in run order, backends and I1 modes interleave (not 4 blocks)
    keys = [(r["backend"], r["i1_mode"]) for r in e3]
    assert keys == sorted(keys, key=lambda x: (x[0] != "sqlite", x[1] != "local"))
    e3_meta = json.loads((tmp_path / "E3_query.json").read_text())
    assert e3_meta["workloads"] and all("seed" in w for w in e3_meta["workloads"])
    e4 = read_rows(tmp_path / "E4_fetch.csv")
    assert {r["workload"] for r in e4} >= {"uniform", "realistic", "fixed_width_10"}
    live_only = [r for r in e4 if r["fetch_policy"] == "live_only" and r["overhead"]]
    assert all(float(r["overhead"]) == 1.0 for r in live_only)

    # Phase 2 (P2 §13.3)
    e6 = read_rows(tmp_path / "E6_freshness.csv")
    assert {r["part"] for r in e6} == {"freshness", "staging", "first_index"}
    fresh = {
        (r["T_s"], r["mode"]): float(r["median_age_s"]) for r in e6 if r["part"] == "freshness"
    }
    assert all(fresh[(t, "rsu_reads")] <= fresh[(t, "pcs_only")] for t, _ in fresh)
    biggest_t = max(fresh, key=lambda k: float(k[0]))[0]
    assert fresh[(biggest_t, "pcs_only")] > fresh[(biggest_t, "rsu_reads")]
    e7 = read_rows(tmp_path / "E7_location.csv")
    assert {r["mode"] for r in e7} == {"location", "direct_ingest"}
    radius = [r for r in e7 if r["scope"] == "radius"]
    location = [r for r in radius if r["mode"] == "location"]
    assert {r["window"] for r in location} == {"past", "present"}
    touched = [float(r["mean_rsus_in_s"]) for r in location if r["window"] == "past"]
    assert touched == sorted(touched) and touched[0] < touched[-1]  # more RSUs as r grows
    # The baseline answers the same question at every radius; both answers are exact
    assert {(r["r_m"], r["window"]) for r in radius if r["mode"] == "direct_ingest"} == {
        (r["r_m"], r["window"]) for r in location
    }
    points = [r for r in e7 if r["scope"] == "point"]
    assert points and all(r["correct"] == "True" for r in points)
    assert any(int(r["true_results"]) > 0 for r in points)
    for r in points:
        assert int(r["rows_returned"]) == int(r["true_results"])
        if r["mode"] == "direct_ingest":  # a location query also reads PCS staging
            assert int(r["payloads_fetched"]) >= int(r["true_results"])
            assert int(r["indexes_searched"]) >= (int(r["true_results"]) > 0)
        assert int(r["entries_returned"]) >= int(r["payloads_fetched"])
        assert int(r["searches"]) >= int(r["indexes_searched"])
    assert any(int(r["entries_returned"]) > int(r["payloads_fetched"]) for r in points)
    by_point = {(r["r_m"], r["window"], r["point"], r["mode"]): r for r in points}
    for (rm, w, pt, mode), r in by_point.items():
        if mode == "location":
            base = by_point[(rm, w, pt, "direct_ingest")]
            assert int(base["payloads_fetched"]) >= int(r["payloads_fetched"])
    e7_table = summary.split("## E7")[1].split("\n## ")[0]
    table_rows = [x for x in e7_table.splitlines() if x.startswith(("| location", "| direct"))]
    assert len(table_rows) == len(radius)  # per-point rows stay in the CSV
    e8 = read_rows(tmp_path / "E8_ingest.csv")
    workers = {r["build_workers"] for r in e8 if r.get("path") == "phase2"}
    assert workers == {"1", "2", "4", "8"}
    assert {r["path"] for r in e8 if r["part"] == "throughput"} == {"phase1", "phase2"}
    e2_rows = [r for r in e8 if r.get("timed") == "e2_ingest_total"]
    assert {r["path"] for r in e2_rows} == {"phase1", "phase2"}
    for r in e2_rows:
        total = float(r["ingest_s"]) + float(r["build_s"]) + float(r["merge_s"])
        assert (
            abs(float(r["us_per_record"]) - total / int(r["records"]) * 1e6)
            < 0.02 * float(r["us_per_record"]) + 5
        )
    separate = [r for r in e8 if r.get("timed") == "separate"]
    assert all(r["merge_s"] == "" for r in separate)
    # No build hides inside ingest_s: each path's builds show up in build_s
    assert all(float(r["build_s"]) > 0 for r in separate)
    assert all(float(r["merge_s"]) > 0 for r in e2_rows if r["path"] == "phase1")
    assert "ingest_total" in summary and "merges not run" in summary
    ops = {r["op"] for r in e8 if r["part"] == "envelope"}
    assert ops == {"seal", "open_and_verify", "hpke_open", "ed25519_verify", "record_hash"}

    # --summarize rebuilds the same SUMMARY.md from the files, and includes RUN_NOTES.md
    original = (tmp_path / "SUMMARY.md").read_text()
    (tmp_path / "SUMMARY.md").unlink()
    assert bench.main(["--summarize", "--out", str(tmp_path)]) == 0
    assert (tmp_path / "SUMMARY.md").read_text() == original
    (tmp_path / "RUN_NOTES.md").write_text("The machine slept once.")
    bench.main(["--summarize", "--out", str(tmp_path)])
    assert "## Run notes\n\nThe machine slept once." in (tmp_path / "SUMMARY.md").read_text()


def test_summarize_needs_results(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        bench.main(["--summarize", "--out", str(tmp_path)])
    with pytest.raises(SystemExit):
        bench.main(["--out", str(tmp_path)])  # no profile and no --summarize
