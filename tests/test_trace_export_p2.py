"""Phase 2 trace export (P2 §11): per-RSU and cloud adversary views, built each from its own
trace and never merged, and the ground truth with regions, RSUs and query points."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from rangesse.config import Config
from rangesse.eval import trace_export
from rangesse.rsu.trace import TRACE_FIELDS
from rangesse.sim.simulation import SimSettings


@pytest.fixture(scope="module")
def export(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    out = tmp_path_factory.mktemp("p2export")
    cfg = Config(n_min=8, k_min=3, b_max=64)
    trace_export.run_phase2(out, cfg, SimSettings(vehicles=8, seed=4), 300.0, 25, seed=4)
    yield out


def load(path: Path) -> Any:
    return json.loads(path.read_text())


def rsu_dirs(out: Path) -> list[Path]:
    return sorted((out / "adversary").glob("rsu_*"))


def test_layout(export: Path) -> None:
    adversary = sorted(p.name for p in (export / "adversary").iterdir())
    assert adversary == ["cloud"] + [f"rsu_{i}" for i in range(1, 10)]
    assert sorted(p.name for p in (export / "adversary" / "cloud").iterdir()) == [
        "adversary_view.json",
        "cs_trace.jsonl",
    ]
    for d in rsu_dirs(export):
        assert sorted(p.name for p in d.iterdir()) == ["adversary_view.json", "rsu_trace.jsonl"]
    assert [p.name for p in (export / "ground_truth").iterdir()] == ["ground_truth.json"]
    assert not (export / "work").exists()


def test_each_rsu_view_comes_from_its_own_trace_only(export: Path) -> None:
    for d in rsu_dirs(export):
        rsu_id = int(d.name.split("_")[1])
        view = load(d / "adversary_view.json")
        trace = [json.loads(line) for line in (d / "rsu_trace.jsonl").read_text().splitlines()]
        assert view["format"] == trace_export.RSU_ADVERSARY_FORMAT and view["rsu_id"] == rsu_id
        assert view["events"] == trace and view["trace_records"] == len(trace)
        assert all(tuple(r) == TRACE_FIELDS for r in trace)
        assert "collusion" in view


def test_adversary_views_are_never_merged(export: Path) -> None:
    """No adversary file holds another adversary's data: the cloud's files carry no envelope
    digest, an RSU's files no index id, rid or token, and no RSU's files another RSU's
    digests."""
    cloud_text = "".join(p.read_text() for p in (export / "adversary" / "cloud").iterdir())
    cloud_trace = [
        json.loads(line)
        for line in (export / "adversary" / "cloud" / "cs_trace.jsonl").read_text().splitlines()
    ]
    cloud_items = {r["index_id"] for r in cloud_trace if r["index_id"]}
    cloud_items |= {r["token"] for r in cloud_trace if r["token"]}
    cloud_items |= {rid for r in cloud_trace for rid in (r["rids"] or [])}
    digests_of: dict[str, set[str]] = {}
    for d in rsu_dirs(export):
        trace = [json.loads(line) for line in (d / "rsu_trace.jsonl").read_text().splitlines()]
        digests_of[d.name] = {dg for r in trace for dg in r["digests"]}
    assert cloud_items and all(digests_of.values())
    for name, digests in digests_of.items():
        text = "".join(p.read_text() for p in (export / "adversary" / name).iterdir())
        assert not any(item in text for item in cloud_items), name
        assert not any(dg in cloud_text for dg in digests), name
        for other, theirs in digests_of.items():
            if other != name:
                assert not any(dg in text for dg in theirs - digests), (name, other)
    view = load(export / "adversary" / "cloud" / "adversary_view.json")
    assert view["format"] == trace_export.ADVERSARY_FORMAT and "rsu_id" not in view


def test_no_ground_truth_in_any_adversary_file(export: Path) -> None:
    truth = load(export / "ground_truth" / "ground_truth.json")
    secrets = {r["vid"] for r in truth["reports"]}
    secrets |= {repr(q["lat"]) for q in truth["queries"]}
    secrets |= {repr(q["lon"]) for q in truth["queries"]}
    forbidden = {"lat", "lon", "vid", "speed", "handle", "region_id", "ts"}
    for path in (export / "adversary").rglob("*"):
        if not path.is_file():
            continue
        text = path.read_text()
        assert not any(s in text for s in secrets), path
        docs = (
            [json.loads(line) for line in text.splitlines()]
            if path.suffix == ".jsonl"
            else [json.loads(text)]
        )
        assert not keys_in(docs) & forbidden, path


def keys_in(value: Any) -> set[str]:
    """Every key of every mapping inside value."""
    if isinstance(value, dict):
        return set(value) | {k for v in value.values() for k in keys_in(v)}
    if isinstance(value, list):
        return {k for v in value for k in keys_in(v)}
    return set()


def test_ground_truth_has_regions_rsus_and_query_points(export: Path) -> None:
    truth = load(export / "ground_truth" / "ground_truth.json")
    assert truth["format"] == trace_export.GROUND_TRUTH_FORMAT_P2
    assert truth["indexes"] and all(i["region_id"] in range(1, 10) for i in truth["indexes"])
    inserts = [r for r in truth["records"] if r["cause"] == "insert"]
    assert inserts and all("rsu_id" in r and "region_id" in r for r in inserts)
    assert all(r["region_id"] == r["rsu_id"] for r in inserts)  # one region per RSU here
    assert len(truth["queries"]) == 25
    for q in truth["queries"]:
        assert {"lat", "lon", "r_m", "rsus_selected", "regions", "rsus_read"} <= set(q)
    assert {r["rsu_id"] for r in truth["rsus"]} == set(range(1, 10))
    # Every digest an RSU saw is explained by the ground truth
    for d in rsu_dirs(export):
        trace = [json.loads(line) for line in (d / "rsu_trace.jsonl").read_text().splitlines()]
        submitted = {dg for r in trace if r["event"] == "submit" for dg in r["digests"]}
        assert submitted <= set(truth["envelopes"])


def test_cloud_queries_touch_only_the_regions_of_s(export: Path) -> None:
    truth = load(export / "ground_truth" / "ground_truth.json")
    view = load(export / "adversary" / "cloud" / "adversary_view.json")
    region_of = {i["index_id"]: i["region_id"] for i in truth["indexes"]}
    seen = 0
    for q in truth["queries"]:
        if q["adversary_query"] is None:
            continue
        seen += 1
        touched = {region_of[i] for i in view["queries"][q["adversary_query"]]["index_ids"]}
        assert touched <= set(q["regions"])
    assert seen > 5


def test_cli(tmp_path: Path) -> None:
    out = tmp_path / "cli"
    args = ["--phase2", "--out", str(out), "--seconds", "120", "--queries", "3", "--grid", "2"]
    assert trace_export.main(args) == 0
    assert sorted(p.name for p in (out / "adversary").iterdir()) == [
        "cloud",
        "rsu_1",
        "rsu_2",
        "rsu_3",
        "rsu_4",
    ]


def test_uploads_and_merges_stay_outside_query_segments(export: Path) -> None:
    """Every upload, merge download and deletion the cloud saw is an event of the view, not
    swallowed by a query that happened at the same simulated instant."""
    trace = [
        json.loads(line)
        for line in (export / "adversary" / "cloud" / "cs_trace.jsonl").read_text().splitlines()
    ]
    view = load(export / "adversary" / "cloud" / "adversary_view.json")
    other = ("put_payloads", "put_dict", "dump_dict", "delete_index", "delete_payloads")
    in_trace = sum(1 for r in trace if r["call"] in other)
    in_events = sum(1 for e in view["events"] if e["call"] in other)
    assert in_trace > 0 and in_events == in_trace
    queried = sum(len(q["searches"]) for q in view["queries"])
    assert queried == sum(1 for r in trace if r["call"] == "search")


@pytest.fixture(scope="module")
def merged_export(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A run with many merges (s = 2, small batches), so some indexes are built and merged
    away within one simulation step."""
    out = tmp_path_factory.mktemp("p2merged")
    cfg = Config(n_min=4, k_min=2, b_max=16, s=2, delta_s=20.0)
    trace_export.run_phase2(out, cfg, SimSettings(rows=2, cols=2, vehicles=8, seed=4), 400.0, 30, 4)
    return out


def test_ground_truth_lists_each_index_rids(merged_export: Path) -> None:
    """SPEC-QUESTION 69: every index the cloud saw, including one built and merged within a
    single simulation step, is in the ground truth with the rids it holds; every rid a query
    fetched belongs to one of the indexes that query searched."""
    truth = load(merged_export / "ground_truth" / "ground_truth.json")
    view = load(merged_export / "adversary" / "cloud" / "adversary_view.json")
    rids_of = {i["index_id"]: set(i["rids"]) for i in truth["indexes"]}
    uploaded = {e["index_id"] for e in view["events"] if e["call"] == "put_dict"}
    assert uploaded and uploaded == set(rids_of)
    transient = [i for i in truth["indexes"] if i["gone"] == i["first_seen"]]
    assert transient  # built and merged within one step: only the commit-time capture sees it
    for entry in truth["indexes"]:
        assert len(entry["rids"]) == entry["n"]  # no deletes in this run: n is all INS
    fetched = 0
    for q in view["queries"]:
        owned = set().union(*(rids_of[i] for i in q["index_ids"])) if q["index_ids"] else set()
        assert set(q["fetched_rids"]) <= owned
        fetched += len(q["fetched_rids"])
    assert fetched > 0


def test_phase2_export_with_a_workload(tmp_path: Path) -> None:
    """SPEC-QUESTION 68: the workload sets every query's speed range; its name is in the ground
    truth only."""
    from rangesse.eval import workloads

    w = workloads.fixed_width(10, 12, seed=5)
    cfg = Config(n_min=8, k_min=3, b_max=64)
    trace_export.run_phase2(tmp_path, cfg, SimSettings(vehicles=6, seed=2), 200.0, 0, 3, w)
    truth = load(tmp_path / "ground_truth" / "ground_truth.json")
    assert [(q["lo"], q["hi"]) for q in truth["queries"]] == [(q.lo, q.hi) for q in w.queries]
    assert truth["workload"]["name"] == "fixed_width_10" and truth["run"]["workload"] == w.name
    for path in (tmp_path / "adversary").rglob("*"):
        if path.is_file():
            assert "fixed_width" not in path.read_text(), path


def _old_inside(t: float, spans: list[tuple[float, float]]) -> bool:
    """The export's span test before it was built once (kept here as the reference)."""
    import bisect

    i = bisect.bisect_right([s for s, _ in spans], t) - 1
    return i >= 0 and t <= spans[i][1]


def test_spans_built_once_match_the_old_test() -> None:
    """Spans.inside gives exactly what the old per-call version gave, so the export filters the
    same trace records (identical output)."""
    import random

    rng = random.Random(7)
    for _ in range(200):
        starts = sorted(rng.uniform(0, 100) for _ in range(rng.randrange(0, 30)))
        # disjoint segments, as queries make them, and some overlapping or zero-length ones
        spans = sorted((s, s + rng.choice([0.0, 0.001, rng.uniform(0, 5)])) for s in starts)
        times = [rng.uniform(-5, 110) for _ in range(100)]
        times += [s for s, _ in spans] + [e for _, e in spans] + [e + 1e-9 for _, e in spans]
        built = trace_export.Spans(spans)
        assert [built.inside(t) for t in times] == [_old_inside(t, spans) for t in times]
    records = [{"time": float(t)} for t in range(50)]
    spans = [(3.0, 3.0), (10.0, 12.5), (40.0, 49.0)]
    built = trace_export.Spans(spans)
    assert [r for r in records if not built.inside(r["time"])] == [
        r for r in records if not _old_inside(r["time"], spans)
    ]


def test_scratch_on_tmpfs_and_removed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    made: list[Path] = []
    original = trace_export.scratch_dir

    def spy() -> Path:
        made.append(original())
        return made[-1]

    monkeypatch.setattr(trace_export, "scratch_dir", spy)
    cfg = Config(n_min=4, k_min=2, b_max=32)
    trace_export.run_phase2(tmp_path, cfg, SimSettings(rows=2, cols=2, vehicles=4), 60.0, 3, 1)
    assert len(made) == 1 and not made[0].exists()  # removed after the export
    if Path("/dev/shm").is_dir():
        assert made[0].parent == Path("/dev/shm")
    assert (tmp_path / "ground_truth" / "ground_truth.json").exists()
