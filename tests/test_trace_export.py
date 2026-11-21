"""The trace export: the adversary view holds only what the CS saw, never ground truth
(in the style of section 12 test 7)."""

import base64
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from rangesse.config import I1Mode, phase1
from rangesse.datagen.speeds import generate
from rangesse.encoding import IndexTuple, Op, PayloadPlain, encode_payload, encode_tuple
from rangesse.eval import trace_export, workloads
from rangesse.storage.trace import read_trace

ADVERSARY_KEYS = {
    "format", "segmentation", "public_parameters", "trace_records", "queries", "events",
    "query", "time", "index_ids", "searches", "index_id", "name", "token", "response_count",
    "fetched_rids", "missing_rids", "call", "rids", "count", "bytes",
    *trace_export.PUBLIC_PARAMETERS,
}  # fmt: skip
GROUND_TRUTH_ONLY_KEYS = {
    "lo", "hi", "t1", "t2", "start", "end", "results", "adversary_query", "speed", "ts", "vid",
    "data", "handle", "valid_from", "valid_to", "replaces", "replaced_by", "deleted_at", "records",
    "dataset", "workload", "config", "run", "warning",
}  # fmt: skip


def walk(value: Any) -> Iterator[tuple[str | None, Any]]:
    """Every (key, value) pair, recursively; list items come with key None."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield key, item
            yield from walk(item)
    elif isinstance(value, list):
        for item in value:
            yield None, item
            yield from walk(item)


@pytest.fixture(params=[("local", True), ("remote", True), ("local", False)])
def exported(request: pytest.FixtureRequest, tmp_path: Path) -> dict[str, Any]:
    mode, rekey = request.param
    cfg = phase1(i1_mode=mode, rekey_payloads=rekey, route="scoped")  # type: ignore[arg-type]
    data = generate(600, seed=11, skew=0.3)
    windows = [(int(data.ts[0]), int(data.ts[299])), (int(data.ts[300]), int(data.ts[-1]))]
    workload = workloads.uniform(60, seed=12).with_windows(windows, seed=13)
    adversary, truth = trace_export.run(
        tmp_path, cfg, data, workload, batches=6, deletes=25, seed=14
    )
    return {
        "dir": tmp_path,
        "adversary_path": adversary,
        "truth_path": truth,
        "adversary": json.loads(adversary.read_text()),
        "truth": json.loads(truth.read_text()),
        "data": data,
        "workload": workload,
        "mode": mode,
        "rekey": rekey,
    }


def test_two_separate_folders(exported: dict[str, Any]) -> None:
    out: Path = exported["dir"]
    assert exported["adversary_path"].parent == out / "adversary"
    assert exported["truth_path"].parent == out / "ground_truth"
    assert sorted(p.name for p in (out / "adversary").iterdir()) == [
        "adversary_view.json",
        "cs_trace.jsonl",
    ]
    assert "ground_truth" not in exported["adversary_path"].read_text()


def test_adversary_view_holds_only_what_the_cs_saw(exported: dict[str, Any]) -> None:
    view, truth = exported["adversary"], exported["truth"]
    keys = {key for key, _ in walk(view) if key is not None}
    assert keys <= ADVERSARY_KEYS, keys - ADVERSARY_KEYS
    assert not keys & GROUND_TRUTH_ONLY_KEYS

    text = exported["adversary_path"].read_text()
    data = exported["data"]
    secrets: list[bytes] = []
    for i in range(len(data)):
        a, ts = int(data.speeds[i]), int(data.ts[i])
        secrets += [data.vids[i], i.to_bytes(4, "big")]
        secrets.append(
            encode_payload(PayloadPlain(data.vids[i], ts, a, i.to_bytes(4, "big")), 1024)[:32]
        )
    for record in truth["records"]:
        rid = bytes.fromhex(record["rid"])
        for op in (Op.INS, Op.DEL):
            secrets.append(encode_tuple(IndexTuple(op, rid, record["speed"], record["ts"])))
    for secret in secrets:
        for form in (secret.hex(), base64.b64encode(secret).decode()):
            assert form not in text
    assert "V0" not in text  # vehicle ids look like V0000123

    # No number in the view equals a record ts, a query window bound or a PCS-side time
    forbidden = {int(t) for t in data.ts}
    for q in truth["queries"]:
        forbidden |= {v for v in (q["t1"], q["t2"]) if v is not None}
        forbidden |= {q["start"], q["end"]}
    numbers = {v for _, v in walk(view) if isinstance(v, int | float) and not isinstance(v, bool)}
    assert not numbers & forbidden


def test_adversary_view_is_rebuilt_from_the_trace_alone(exported: dict[str, Any]) -> None:
    trace = read_trace(exported["dir"] / "adversary" / "cs_trace.jsonl")
    segments = [(q["start"], q["end"]) for q in exported["truth"]["queries"]]
    view, mapping = trace_export.adversary_view(
        trace, segments, exported["adversary"]["public_parameters"]
    )
    assert view == exported["adversary"]
    assert mapping == [q["adversary_query"] for q in exported["truth"]["queries"]]
    tokens = {r["token"] for r in trace if r["token"]}
    rids = {rid for r in trace for rid in r["rids"] or []}
    for q in view["queries"]:
        assert {s["token"] for s in q["searches"]} <= tokens
        assert set(q["fetched_rids"]) <= rids


def test_ground_truth_scores_every_visible_query(exported: dict[str, Any]) -> None:
    view, truth = exported["adversary"], exported["truth"]
    visible = [q for q in truth["queries"] if q["adversary_query"] is not None]
    assert [q["adversary_query"] for q in visible] == list(range(len(view["queries"])))
    assert len(truth["queries"]) == len(exported["workload"].queries)
    asked = [(q.lo, q.hi, q.t1, q.t2) for q in exported["workload"].queries]
    assert [(q["lo"], q["hi"], q["t1"], q["t2"]) for q in truth["queries"]] == asked
    known = {r["rid"] for r in truth["records"]}
    for q in view["queries"]:
        assert set(q["fetched_rids"]) <= known  # every fetched rid can be scored
    # A query is invisible only if it made no CS call: with these settings (route scoped),
    # in either mode when no index overlapped its window yet, and in local mode when every
    # index was skipped. test_invisible_queries checks remote mode with route all.


def test_ground_truth_follows_rids_across_rekeying(exported: dict[str, Any]) -> None:
    records = exported["truth"]["records"]
    by_rid = {r["rid"]: r for r in records}
    rekeyed = [r for r in records if r["cause"] == "rekey"]
    if not exported["rekey"]:
        assert not rekeyed
        return
    assert rekeyed
    for r in rekeyed:
        old = by_rid[r["replaces"]]
        assert old["replaced_by"] == r["rid"] and old["end"] == "rekeyed"
        assert (old["speed"], old["ts"]) == (r["speed"], r["ts"])
        assert old["valid_to"] == r["valid_from"]
    removed = [r for r in records if r["end"] == "removed"]
    assert len(removed) == 25 and all(r["deleted_at"] is not None for r in removed)


def test_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    args = [
        "--out",
        str(tmp_path),
        "--records",
        "200",
        "--batches",
        "3",
        "--queries",
        "20",
        "--workload",
        "fixed:10",
        "--rekey",
    ]
    assert trace_export.main(args) == 0
    assert "scoring only" in capsys.readouterr().out
    truth = json.loads((tmp_path / "ground_truth" / "ground_truth.json").read_text())
    assert truth["workload"]["name"] == "fixed_width_10" and truth["config"]["rekey_payloads"]
    with pytest.raises(ValueError):
        trace_export.workload_from("zipf", 1, 1, 256)


@pytest.mark.parametrize("mode", ["local", "remote"])
def test_invisible_queries(tmp_path: Path, mode: I1Mode) -> None:
    """A query no index can match makes no CS call in local mode; with route all, remote
    mode always calls (the random token of 7.4 step 3.2)."""
    data = generate(200, seed=1)
    workload = workloads.Workload("empty", (workloads.Query(250, 255),))
    _, truth_path = trace_export.run(
        tmp_path, phase1(i1_mode=mode), data, workload, batches=1, deletes=0, seed=1
    )
    (q,) = json.loads(truth_path.read_text())["queries"]
    assert q["results"] == 0
    assert (q["adversary_query"] is None) == (mode == "local")
