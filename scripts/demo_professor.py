#!/usr/bin/env python3
"""The full flow in one process: DO, PCS, cloud and DU, with the cloud on SQLite.

Run from anywhere: .venv/bin/python scripts/demo_professor.py
Everything printed is also saved to demo/demo_output.txt. Each run starts from empty files.
Keys, handles and rids use real randomness; only the sample data comes from a seeded generator.
"""

from __future__ import annotations

import math
import random
import secrets
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

from rangesse import crypto
from rangesse.config import phase1
from rangesse.crypto import MasterKeys
from rangesse.encoding import IndexTuple, Op, encode_tuple
from rangesse.pcs.core import PCS, Record
from rangesse.pcs.state import PCSState
from rangesse.storage.sqlite import SQLiteStorage
from rangesse.storage.trace import TracedStorage, TraceWriter, read_trace
from rangesse.tdag import src

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "demo"
CLOUD_DB = DEMO / "cloud.sqlite"
PCS_DB = DEMO / "pcs.sqlite"
TRACE = DEMO / "trace.jsonl"
OUTPUT = DEMO / "demo_output.txt"

DATA_SEED = 2026
RECORDS = 20
SECOND_BATCH = 10
MAX_SPEED = 140
QUERY = (60, 80)
# Where a speed would sit if it were stored in the clear (Section 5 and 6.3)
A_OFFSET_IN_I2_VALUE = 1 + 16  # after op and rid
A_OFFSET_IN_PAYLOAD = 12 + 8 + 8  # after nonce, vid and ts

_out: TextIO


def say(line: str = "") -> None:
    print(line)
    _out.write(line + "\n")
    _out.flush()


def heading(title: str) -> None:
    say()
    say("=" * 78)
    say(title)
    say("=" * 78)


def vid_bytes(number: int) -> bytes:
    return f"V{number:03d}".encode().ljust(8, b"\x00")


def vid_text(vid: bytes) -> str:
    return vid.rstrip(b"\x00").decode()


def clock_text(ts: int) -> str:
    return datetime.fromtimestamp(ts / 1000, UTC).strftime("%H:%M:%S")


def short(value: object, width: int = 24) -> str:
    if isinstance(value, bytes):
        text = value.hex()
        return f"{text[:width]}... ({len(value)} B)" if len(text) > width else text
    return str(value)


def make_records(
    now_ms: int, first: int = 1, count: int = RECORDS, seed: int = DATA_SEED
) -> list[Record]:
    """Speeds spread over 0 to MAX_SPEED, in shuffled order, with recent timestamps."""
    gen = random.Random(seed)  # noqa: S311 - sample data only, never keys or rids
    speeds = [
        max(0, min(MAX_SPEED, round(i * MAX_SPEED / (count - 1)) + gen.randint(-3, 3)))
        for i in range(count)
    ]
    gen.shuffle(speeds)
    return [
        Record(vid_bytes(first + i), now_ms - gen.randint(0, 3_600_000), speeds[i], b"")
        for i in range(count)
    ]


def cloud_query(sql: str, params: tuple[object, ...] = ()) -> int:
    """One count from demo/cloud.sqlite, read directly, as in step 2b."""
    db = sqlite3.connect(f"{CLOUD_DB.as_uri()}?mode=ro", uri=True)
    try:
        return int(db.execute(sql, params).fetchone()[0])
    finally:
        db.close()


def show_manifest(state: PCSState) -> None:
    say(f"  {'index_id':<34}{'level':>5}{'n':>5}{'M2':>5}  time range (UTC)")
    for entry in state.manifest():
        m = entry.meta
        say(
            f"  {m.index_id.hex():<34}{entry.level:>5}{m.n:>5}{m.m2:>5}"
            f"  {clock_text(m.min_ts)} to {clock_text(m.max_ts)}"
        )


def occurrences(haystack: bytes, needle: bytes) -> int:
    """Count every match, overlapping ones included."""
    count, start = 0, haystack.find(needle)
    while start != -1:
        count += 1
        start = haystack.find(needle, start + 1)
    return count


def count_in(cells: list[bytes], needles: set[bytes]) -> int:
    return sum(occurrences(cell, needle) for cell in cells for needle in needles)


def step_1(pcs: PCS, state: PCSState, records: list[Record]) -> list[bytes]:
    heading("Step 1: the DO sends records to the PCS")
    handles = pcs.insert_many(records)
    say(f"{RECORDS} records inserted. The PCS drew two independent random 128-bit ids for each:")
    say("a handle, returned to the DO for deletes, and a storage rid, the only id the cloud sees.")
    say()
    say(f"{'vid':<6}{'ts (Unix ms)':<16}{'UTC':<10}{'speed':>5}  handle    storage rid")
    for record, handle in zip(records, handles, strict=True):
        rid = state.storage_rid(handle)
        assert rid is not None
        say(
            f"{vid_text(record.vid):<6}{record.ts:<16}{clock_text(record.ts):<10}"
            f"{record.speed:>5}  {handle.hex()[:8]}  {rid.hex()[:8]}"
        )
    say("(first 8 hex characters of each)")
    return handles


def step_2(pcs: PCS, state: PCSState) -> None:
    heading("Step 2: the PCS builds the index")
    trace_before = len(read_trace(TRACE))
    meta = pcs.build_batch()
    assert meta is not None and meta.c is not None
    uploads = read_trace(TRACE)[trace_before:]
    entry = state.manifest()[-1]
    say("Manifest entry (kept at the PCS):")
    say(f"  index_id    {meta.index_id.hex()}")
    say(f"  level, tier {entry.level}, {entry.tier}")
    say(f"  n           {meta.n}")
    say(f"  M2          {meta.m2}")
    say(
        f"  time range  [{meta.min_ts}, {meta.max_ts}]"
        f"  ({clock_text(meta.min_ts)} to {clock_text(meta.max_ts)} UTC)"
    )
    say()
    i2 = next(r for r in uploads if r["call"] == "put_dict" and r["name"] == "I2")
    payloads = next(r for r in uploads if r["call"] == "put_payloads")
    say("Uploaded to the cloud:")
    say(f"  I2 entries  {i2['sizes']['req_count']}  ({i2['sizes']['req_bytes']} bytes)")
    say(f"  payloads    {payloads['sizes']['req_count']}  ({payloads['sizes']['req_bytes']} bytes)")
    say()
    say("Local I1, the prefix-count array C (kept at the PCS, never uploaded).")
    say("C[v] = number of tuples with speed < v. Rows are shown only where C changes;")
    say(f"v = {MAX_SPEED + 1} is included so that a record at speed {MAX_SPEED} would show.")
    say()
    say(f"{'v':>5}{'C[v]':>6}  meaning")
    previous = 0
    for v in range(MAX_SPEED + 2):
        if meta.c[v] != previous:
            added = meta.c[v] - previous
            say(f"{v:>5}{meta.c[v]:>6}  {added} tuple(s) at speed {v - 1}")
            previous = meta.c[v]


def step_2b(records: list[Record], handles: list[bytes]) -> None:
    heading("Step 2b: what the cloud stores")
    db = sqlite3.connect(f"{CLOUD_DB.as_uri()}?mode=ro", uri=True)
    say(f"Opened {CLOUD_DB.relative_to(ROOT)} directly with sqlite3, without the PCS.")
    tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
    cells: list[bytes] = []
    aligned: list[bytes] = []
    for table in tables:
        columns = [r[1] for r in db.execute(f"PRAGMA table_info({table})")]
        total = db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]  # noqa: S608
        say()
        say(f"Table {table}: {total} rows. First 5, in hex and truncated:")
        say("  " + " | ".join(columns))
        rows = db.execute(f"SELECT * FROM {table}").fetchall()  # noqa: S608
        for row in rows[:5]:
            say("  " + " | ".join(short(value) for value in row))
        for row in rows:
            cells.extend(v if isinstance(v, bytes) else str(v).encode() for v in row)
    for (value,) in db.execute("SELECT value FROM dict_entries WHERE name = 'I2'"):
        aligned.append(value[A_OFFSET_IN_I2_VALUE : A_OFFSET_IN_I2_VALUE + 2])
    for (blob,) in db.execute("SELECT ciphertext FROM payloads"):
        aligned.append(blob[A_OFFSET_IN_PAYLOAD : A_OFFSET_IN_PAYLOAD + 2])
    db.close()

    vids = {r.vid for r in records}
    vid_names = {vid_text(r.vid).encode() for r in records}
    stamps = {r.ts.to_bytes(8, "big", signed=True) for r in records}
    speeds = {r.speed.to_bytes(2, "big") for r in records}
    stored = sum(len(c) for c in cells)
    windows = sum(max(0, len(c) - 1) for c in cells)

    say()
    say(f"Plaintext check over {stored} stored bytes, every column of every row:")
    vid_hits, name_hits = count_in(cells, vids), count_in(cells, vid_names)
    ts_hits = count_in(cells, stamps)
    say(f"  vids, 8-byte field          {vid_hits} occurrences")
    say(f"  vids, ASCII such as 'V001'  {name_hits} occurrences")
    say(f"  timestamps, 8-byte          {ts_hits} occurrences")
    handle_hits = count_in(cells, set(handles))
    say(f"  handles, 16 bytes           {handle_hits} occurrences")

    file_bytes = b"".join(p.read_bytes() for p in DEMO.glob("cloud.sqlite*"))
    raw_hits = count_in([file_bytes], vids | vid_names | stamps | set(handles))
    say(f"  the same in the raw DB files ({len(file_bytes)} bytes)  {raw_hits} occurrences")

    speed_hits = count_in(cells, speeds)
    expected = windows * len(speeds) / 65536
    controls: set[bytes] = set()
    while len(controls) < 200:
        candidate = secrets.token_bytes(2)
        if candidate not in speeds:
            controls.add(candidate)
    control_rate = count_in(cells, controls) / len(controls)
    say(f"  speeds, 2-byte              {speed_hits} occurrences of {len(speeds)} distinct values")
    say()
    if speed_hits:
        say("  The strict check 'no speed occurs as 2 bytes' is NOT met, and that is expected:")
        say("  ciphertext is random, so any 2-byte value turns up about once per 65,536 bytes.")
    else:
        say("  The strict check 'no speed occurs as 2 bytes' is met in this run, by chance:")
        say("  ciphertext is random, so any 2-byte value turns up about once per 65,536 bytes.")
    say("  What separates chance from a real leak:")
    say(f"    expected by chance for these {len(speeds)} values    {expected:.1f} occurrences")
    say(
        f"    200 random values that are not speeds  {control_rate:.2f} per value,"
        f" against {speed_hits / len(speeds):.2f} per speed"
    )

    aligned_hits = sum(cell in speeds for cell in aligned)
    aligned_expected = len(aligned) * len(speeds) / 65536
    say(
        f"    at the exact offset of the speed field  {aligned_hits} of {len(aligned)} entries"
        f" (chance {aligned_expected:.2f}; stored in the clear it would be {len(aligned)})"
    )

    sample = encode_tuple(IndexTuple(Op.INS, b"\xaa" * 16, records[0].speed, records[0].ts))
    detects = (
        count_in([sample], {records[0].ts.to_bytes(8, "big", signed=True)}) == 1
        and sample[A_OFFSET_IN_I2_VALUE : A_OFFSET_IN_I2_VALUE + 2] in speeds
    )
    say(f"    checker self-test on an unencrypted tuple  {'detected' if detects else 'MISSED'}")
    say()
    clean = (
        vid_hits == name_hits == ts_hits == handle_hits == raw_hits == 0
        and speed_hits <= expected + 6 * math.sqrt(max(expected, 1))
        and aligned_hits <= aligned_expected + 6 * math.sqrt(max(aligned_expected, 1))
        and detects
    )
    say(
        "  RESULT: "
        + (
            "no plaintext vid, timestamp or handle is stored, and speed matches are at"
            " chance level."
            if clean
            else "PLAINTEXT FOUND OR ABOVE CHANCE. Investigate before trusting this store."
        )
    )


def step_3(pcs: PCS, state: PCSState, keys: MasterKeys) -> tuple[list[Record], int]:
    lo, hi = QUERY
    heading(f"Step 3: the DU sends a query, speed in [{lo}, {hi}]")
    meta = state.manifest()[-1].meta
    assert meta.c is not None
    p1, p2 = meta.c[lo], meta.c[hi + 1] - 1
    assert p1 <= p2, "the sample data has no record in the query range"
    node = src(p1, p2, meta.m2)
    tk = crypto.token(crypto.index_keys(keys.mk_idx, meta.index_id).k_lbl2, node)
    say("The DU holds no keys. The PCS does the rest, using local I1 (no cloud round for this):")
    say(f"  position range from I1  [C[{lo}], C[{hi + 1}] - 1] = [{p1}, {p2}]")
    say(
        f"  TDAG2 node chosen       (k={node.k}, s={node.s}),"
        f" covering positions {node.s} to {node.s + (1 << node.k) - 1}"
    )
    say(f"  token sent to the cloud {tk.hex()[:16]}... (first 16 hex of 64)")
    trace_before = len(read_trace(TRACE))
    results = pcs.query(lo, hi)
    sent = next(r for r in read_trace(TRACE)[trace_before:] if r["call"] == "search")
    say(f"  matches the token the cloud logged: {'yes' if sent['token'] == tk.hex() else 'NO'}")
    return results, trace_before


def step_4(results: list[Record], records: list[Record], trace_before: int) -> None:
    lo, hi = QUERY
    heading("Step 4: results")
    say("Decrypted live records returned to the DU:")
    say(f"  {'vid':<6}{'ts':<16}{'speed':>5}")
    for r in sorted(results, key=lambda r: (r.speed, r.vid)):
        say(f"  {vid_text(r.vid):<6}{r.ts:<16}{r.speed:>5}")
    say()
    say(f"Plaintext filter over the original {RECORDS} records:")
    plain = [r for r in records if lo <= r.speed <= hi]
    say(f"  {'vid':<6}{'ts':<16}{'speed':>5}")
    for r in sorted(plain, key=lambda r: (r.speed, r.vid)):
        say(f"  {vid_text(r.vid):<6}{r.ts:<16}{r.speed:>5}")
    say()
    got = {(r.vid, r.ts, r.speed) for r in results}
    want = {(r.vid, r.ts, r.speed) for r in plain}
    say(f"The two sets match: {'YES' if got == want else 'NO'}")
    fetches = [r for r in read_trace(TRACE)[trace_before:] if r["call"] == "get_payloads"]
    fetched = len(fetches[0]["rids"]) if fetches else 0
    say(f"Payloads fetched: {fetched}. True results: {len(want)}.")
    say(f"Extra payloads: {fetched - len(want)}. The node's list can hold false positives and")
    say("dummies. They are fetched too, so the cloud cannot tell which ones matched, and the PCS")
    say("filters them out after decrypting.")


def step_5(trace_before: int) -> None:
    heading("Step 5: the cloud's view of the query")
    say("Everything the cloud logged for this query, as written to demo/trace.jsonl:")
    say()
    lines = TRACE.read_text().splitlines()[trace_before:]
    for line in lines:
        say(line)
    say()
    say(
        f"{len(lines)} calls. The cloud saw a token, list sizes and random rids:"
        " no speed, timestamp or vehicle id."
    )


def step_6(pcs: PCS, records: list[Record], handles: list[bytes], results: list[Record]) -> int:
    lo, hi = QUERY
    heading("Step 6: delete one matching record, then query again")
    target = next(
        i
        for i, r in enumerate(records)
        if (r.vid, r.ts, r.speed) in {(x.vid, x.ts, x.speed) for x in results}
    )
    record = records[target]
    trace_before = len(read_trace(TRACE))
    pcs.delete(handles[target])
    calls = len(read_trace(TRACE)) - trace_before
    say(
        f"Deleted {vid_text(record.vid)} by its handle {handles[target].hex()[:8]}"
        f" (speed {record.speed}). Calls reaching the cloud: {calls}."
    )
    again = pcs.query(lo, hi)
    say(f"Query [{lo}, {hi}] now returns:")
    for r in sorted(again, key=lambda r: (r.speed, r.vid)):
        say(f"  {vid_text(r.vid):<6}{r.ts:<16}{r.speed:>5}")
    gone = all(r.vid != record.vid for r in again)
    say(f"{vid_text(record.vid)} no longer appears: {'YES' if gone else 'NO'}")
    say("Its tombstone is in the PCS buffer for now. Its ciphertext stays on the cloud until")
    say("consolidation (step 7).")
    return target


def fetched_count(trace_before: int) -> int:
    fetches = [r for r in read_trace(TRACE)[trace_before:] if r["call"] == "get_payloads"]
    return sum(len(r["rids"]) for r in fetches)


def step_7(
    pcs: PCS, state: PCSState, records: list[Record], handles: list[bytes], deleted: int
) -> None:
    lo, hi = QUERY
    heading("Step 7: a second batch, then consolidation")
    second = make_records(
        int(time.time() * 1000), first=RECORDS + 1, count=SECOND_BATCH, seed=DATA_SEED + 1
    )
    pcs.insert_many(second)
    meta = pcs.build_batch()
    assert meta is not None
    say(
        f"The DO sent {len(second)} more records ({vid_text(second[0].vid)} to"
        f" {vid_text(second[-1].vid)}), speeds: {', '.join(str(r.speed) for r in second)}."
    )
    say(f"The PCS built them into a second index with n = {meta.n}: the {len(second)} records")
    say(f"plus {meta.n - len(second)} tombstone ({vid_text(records[deleted].vid)}'s, from step 6).")
    say()
    say("Manifest before consolidation:")
    show_manifest(state)

    gone_rid = state.storage_rid(handles[deleted])  # pending deletion: still in the directory
    assert gone_rid is not None
    payload_sql = "SELECT COUNT(*) FROM payloads WHERE rid = ?"
    payload_before = cloud_query(payload_sql, (gone_rid,))
    old_ids = [e.meta.index_id for e in state.manifest()]
    trace_before = len(read_trace(TRACE))
    before = pcs.query(lo, hi)
    fetched_before = fetched_count(trace_before)

    say()
    say("Consolidation (s = 2): the two level-0 indexes are merged into one level-1 index.")
    trace_before = len(read_trace(TRACE))
    (merge,) = pcs.consolidate()
    calls = [r["call"] for r in read_trace(TRACE)[trace_before:]]
    assert merge.new is not None
    say(
        f"  INS and DEL pairs cancelled: {merge.cancelled}. Records in the merged index:"
        f" {merge.new.n}. New index_id, so a new key."
    )
    say(f"  Cloud calls, in order: {', '.join(calls)}.")
    say()
    say("Manifest after consolidation:")
    show_manifest(state)

    payload_after = cloud_query(payload_sql, (gone_rid,))
    old_rows = sum(
        cloud_query("SELECT COUNT(*) FROM dict_entries WHERE index_id = ?", (index_id,))
        for index_id in old_ids
    )
    say()
    name = vid_text(records[deleted].vid)
    say(f"{name}'s payload in {CLOUD_DB.relative_to(ROOT)} (storage rid {gone_rid.hex()[:8]}):")
    say(f"  rows before consolidation  {payload_before}")
    say(f"  rows after consolidation   {payload_after}")
    say(f"  {'GONE' if payload_after == 0 else 'STILL THERE'}")
    say(f"Rows left in dict_entries for the two old indexes: {old_rows}.")

    trace_before = len(read_trace(TRACE))
    after = pcs.query(lo, hi)
    fetched_after = fetched_count(trace_before)
    say()
    say(f"Query [{lo}, {hi}] before and after consolidation:")
    say(f"  {'vid':<6}{'ts':<16}{'speed':>5}")
    for r in sorted(after, key=lambda r: (r.speed, r.vid)):
        say(f"  {vid_text(r.vid):<6}{r.ts:<16}{r.speed:>5}")
    key = {(r.vid, r.ts, r.speed) for r in after}
    same = key == {(r.vid, r.ts, r.speed) for r in before}
    everything = [r for i, r in enumerate(records) if i != deleted] + second
    expected = {(r.vid, r.ts, r.speed) for r in everything if lo <= r.speed <= hi}
    say(f"Result unchanged by consolidation: {'YES' if same else 'NO'}")
    say(f"Matches the plaintext filter of all live records: {'YES' if key == expected else 'NO'}")
    say(
        f"{vid_text(records[deleted].vid)} absent: "
        f"{'YES' if all(r.vid != records[deleted].vid for r in after) else 'NO'}"
    )
    say(f"Payloads fetched: {fetched_before} before, {fetched_after} after; {len(after)} results.")
    if fetched_after < fetched_before:
        say("Fewer after: one list from the merged index instead of one per index.")


def main() -> None:
    global _out
    DEMO.mkdir(exist_ok=True)
    for path in [OUTPUT, TRACE, *DEMO.glob("cloud.sqlite*"), *DEMO.glob("pcs.sqlite*")]:
        path.unlink(missing_ok=True)

    with open(OUTPUT, "w", encoding="utf-8") as _out:
        keys = MasterKeys.generate()  # real randomness, held only in this process
        records = make_records(int(time.time() * 1000))
        writer = TraceWriter(TRACE)
        backend = SQLiteStorage(CLOUD_DB)
        state = PCSState(PCS_DB)
        pcs = PCS(phase1(s=2), keys, state, TracedStorage(backend, writer))

        say("Range-SSE demo: DO -> PCS -> cloud, DU -> PCS -> cloud")
        say(
            f"Cloud database: {CLOUD_DB.relative_to(ROOT)}."
            " Mode: local I1, route all, all_l2, consolidation step s = 2."
        )

        handles = step_1(pcs, state, records)
        step_2(pcs, state)
        step_2b(records, handles)
        results, trace_before = step_3(pcs, state, keys)
        step_4(results, records, trace_before)
        step_5(trace_before)
        deleted = step_6(pcs, records, handles, results)
        step_7(pcs, state, records, handles, deleted)

        say()
        say(f"Saved to {OUTPUT.relative_to(ROOT)}.")
        state.close()
        backend.close()
        writer.close()


if __name__ == "__main__":
    main()
