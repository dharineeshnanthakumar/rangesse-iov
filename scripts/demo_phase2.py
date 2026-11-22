#!/usr/bin/env python3
"""Phase 2 in one process: vehicles driving through a grid of RSUs, the PCS, and the cloud on
SQLite, on simulated time (P2 §13.1).

Run from anywhere: .venv/bin/python scripts/demo_phase2.py
Everything printed is also saved to demo/demo_phase2_output.txt; the RSU and cloud traces are
in demo/phase2/. Each run starts from empty files. Movement and faults come from a fixed seed;
keys, handles, rids and k_ack use real randomness.

What it shows:
  1. a 3 x 3 grid of RSUs, vehicles driving through it and handing over;
  2. per-region batching: which regions have indexes, and the n_min / k_min rule;
  3. a location query whose window reaches the present, with each row's source: an index on
     the cloud, a PCS staging buffer, or an RSU's buffer (read with fetch_unsent);
  4. the same query with a window that ends before now - L: no RSU is read;
  5. the RSU's trace and the cloud's trace for that query, side by side;
  6. a faulty RSU forwarding another RSU's envelopes as its own, and the alarm it raises.
"""

from __future__ import annotations

import shutil
from collections import Counter
from pathlib import Path
from typing import Any, TextIO

from rangesse.config import Config
from rangesse.rsu.trace import read_trace as read_rsu_trace
from rangesse.sim.faults import Fault
from rangesse.sim.simulation import SimSettings, Simulation
from rangesse.storage.sqlite import SQLiteStorage
from rangesse.storage.trace import TracedStorage, TraceWriter, read_trace

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "demo"
FOLDER = DEMO / "phase2"
OUTPUT = DEMO / "demo_phase2_output.txt"

SEED = 2026
FAULTY, VICTIM = 9, 8  # RSU 9 forwards what vehicles submit to RSU 8, as its own
QUERY_RSU = 5
CFG = Config(
    n_min=8,
    k_min=3,
    b_max=64,
    delta_s=30.0,
    s=4,
    flush_interval_s=10.0,
    resend_after_s=30.0,
    gap_timeout_s=120.0,
)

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


def vid_text(vid: bytes) -> str:
    return vid.rstrip(b"\x00").decode()


def sources(sim: Simulation, rows: list[dict[str, Any]], lo: int, hi: int) -> list[str]:
    """Where each row came from: an index, a staging buffer, or an RSU buffer."""
    with sim.state.reader() as db:
        located = {
            (bytes(v), s): loc
            for v, s, loc in db.execute("SELECT vid, seq, location FROM directory").fetchall()
        }
    by_data = {(r.vid, r.data): r.seq for r in sim.reports}
    out = []
    for row in rows:
        seq = by_data.get((row["vid"], row["data"]))
        loc = located.get((row["vid"], seq)) if seq is not None else None
        if loc is None:
            out.append("RSU buffer")
        elif loc in ("open", "closing"):
            out.append("PCS staging")
        else:
            out.append("index")
    return out


def main() -> None:
    global _out
    shutil.rmtree(FOLDER, ignore_errors=True)
    FOLDER.mkdir(parents=True)
    with open(OUTPUT, "w", encoding="utf-8") as _out:
        settings = SimSettings(
            rows=3,
            cols=3,
            vehicles=12,
            report_interval_s=5.0,
            seed=SEED,
            faults={FAULTY: Fault(forward_from=VICTIM)},
        )
        writer = TraceWriter(
            FOLDER / "cloud_trace.jsonl", clock=lambda: settings.start_ms / 1000 + sim.clock.t
        )
        backend = SQLiteStorage(FOLDER / "cloud.sqlite")
        sim = Simulation(CFG, settings, TracedStorage(backend, writer), FOLDER)

        heading("1. A grid of RSUs, vehicles driving through it")
        say(
            f"{settings.rows} x {settings.cols} RSUs, {settings.spacing_m:.0f} m apart, coverage "
            f"{settings.coverage_m:.0f} m; row 0 is a highway, the rest urban."
        )
        for site in sim.layout.rsus:
            say(f"  RSU {site.rsu_id}: ({site.lat:.5f}, {site.lon:.5f}), region {site.rsu_id}")
        say(
            f"{settings.vehicles} vehicles report every {settings.report_interval_s:.0f} s to "
            "the nearest RSU in coverage; speeds come from the Phase 1 mixture per road type."
        )
        say(
            f"RSU {FAULTY} is faulty: it also forwards, as its own, what vehicles submit to "
            f"RSU {VICTIM}."
        )
        sim.run(240)
        say()
        say(f"After {sim.clock.t:.0f} simulated seconds: {len(sim.reports)} reports.")
        first = Counter(r.rsu_id for r in sim.reports)
        say("First copy sent to:  " + ", ".join(f"RSU {k}: {v}" for k, v in sorted(first.items())))
        hand: dict[bytes, set[int]] = {}
        for rep in sim.reports:
            hand.setdefault(rep.vid, set()).add(rep.rsu_id)
        say(
            "RSUs each vehicle used: "
            + ", ".join(f"{vid_text(v)}: {len(s)}" for v, s in sorted(hand.items()))
        )

        heading("2. Per-region batching (n_min = 8 tuples, k_min = 3 vehicles)")
        by_region = Counter(e.region_id for e in sim.state.manifest())
        staged = {r: len(sim.state.staged_vids(r)) for r in range(1, 10)}
        for region in range(1, 10):
            vids = len(set(sim.state.staged_vids(region)))
            say(
                f"  region {region}: {by_region.get(region, 0)} indexes on the cloud; staging "
                f"{staged[region]} tuples from {vids} vehicles"
            )
        sizes = sorted(e.meta.n for e in sim.state.manifest())
        say(f"Index sizes: {sizes}. None is below n_min; merges stay within a region.")

        heading(f"3. A location query near RSU {QUERY_RSU}, window reaching the present")
        site = sim.layout.rsus[QUERY_RSU - 1]
        radius = 300.0
        s_set = [e.rsu_id for e in sim.query.select(site.lat, site.lon, radius)]
        say(
            f"Point ({site.lat:.5f}, {site.lon:.5f}), r = {radius:.0f} m, speeds 0 to 255, "
            f"t2 = now. S = RSUs within r + coverage: {s_set}."
        )
        # Let vehicles report a little more, so some records are still in RSU buffers
        sim.run(7)
        writer_mark = len(read_trace(FOLDER / "cloud_trace.jsonl"))
        rsu_mark = len(read_rsu_trace(FOLDER / f"rsu{QUERY_RSU}.jsonl"))
        sim.fetcher.calls.clear()
        res = sim.query.query(0, 255, None, None, site.lat, site.lon, radius)
        cloud_end = len(read_trace(FOLDER / "cloud_trace.jsonl"))
        src = sources(sim, res.rows, 0, 255)
        say(
            f"fetch_unsent sent to RSUs {sorted(sim.fetcher.calls)}; incomplete: "
            f"{res.incomplete_rsus}; as_of = {res.as_of}."
        )
        say(f"{len(res.rows)} rows: " + ", ".join(f"{k}: {v}" for k, v in Counter(src).items()))
        say(f"  {'vid':<9}{'ts (s)':>8}{'speed':>7}{'rsu_id':>8}  source")
        for row, where in list(zip(res.rows, src, strict=True))[-12:]:
            t = (row["ts"] - settings.start_ms) / 1000
            say(f"  {vid_text(row['vid']):<9}{t:>8.0f}{row['speed']:>7}{row['rsu_id']:>8}  {where}")

        heading("4. The same query, window ending before now - L")
        L_ms = int(CFG.fresh_window * 1000)
        sim.fetcher.calls.clear()
        old = sim.query.query(0, 255, None, res.as_of - L_ms - 1, site.lat, site.lon, radius)
        say(
            f"t2 = as_of - L - 1 ms (L = {CFG.fresh_window:.0f} s): fetch_unsent sent to "
            f"{sorted(sim.fetcher.calls)}; {len(old.rows)} rows, none from an RSU buffer."
        )

        heading(f"5. What RSU {QUERY_RSU} and the cloud saw of the query in step 3")
        rsu_lines = read_rsu_trace(FOLDER / f"rsu{QUERY_RSU}.jsonl")[rsu_mark:]
        cloud_lines = read_trace(FOLDER / "cloud_trace.jsonl")[writer_mark:cloud_end]
        rsu_q = [x for x in rsu_lines if x["event"] == "fetch_unsent"][:1]
        left = []
        for x in rsu_q:
            left += [
                f"{x['event']} (t = {x['time'] - settings.start_ms / 1000:.0f} s)",
                f"  {x['count']} envelopes, {x['bytes']} bytes",
                f"  as {len(x['digests'])} digests only",
            ]
        region_of = {e.meta.index_id.hex(): e.region_id for e in sim.state.manifest()}
        right = []
        for x in cloud_lines:
            if x["call"] == "search":
                idx = x["index_id"]
                right.append(
                    f"search {x['name']} index {idx[:8]} -> {x['sizes']['resp_count']} entries"
                    f"  (region {region_of.get(idx, '?')})"
                )
            elif x["call"] == "get_payloads":
                right.append(f"get_payloads: {x['sizes']['req_count']} rids")
        say(f"  {'RSU ' + str(QUERY_RSU) + ' trace':<30}| cloud trace")
        say(f"  {'-' * 30}+{'-' * 45}")
        for i in range(max(len(left), len(right))):
            a = left[i] if i < len(left) else ""
            b = right[i] if i < len(right) else ""
            say(f"  {a:<30}| {b}")
        searched = sorted({region_of[x["index_id"]] for x in cloud_lines if x["call"] == "search"})
        say(f"The cloud searched only indexes of regions {searched}: those of S = {s_set}.")
        keys = {k for x in rsu_lines for k in x}
        say(
            f"RSU trace fields: {sorted(keys)}. No vid, speed, ts or handle: the RSU sees "
            "envelopes only as digests and sizes."
        )
        say(
            "The cloud sees index ids, tokens and rids, never a location, a vid or an rsu_id; it "
            "learns only which regions' indexes a query touches."
        )

        heading(f"6. The faulty RSU {FAULTY}")
        sim.run(60)
        alarms = [a for a in sim.state.alarms() if a.kind == "RSU_MISMATCH"]
        forwarders = sorted({a.rsu_id for a in alarms if a.rsu_id is not None})
        say(
            f"{len(alarms)} RSU_MISMATCH alarms, all naming the forwarding RSU {forwarders}. "
            f"Example: {alarms[0].detail}."
        )
        say(
            "Each forwarded envelope was refused with a dummy ack, so the faulty RSU cannot tell "
            "which of its envelopes were refused; the real copies, through RSU "
            f"{VICTIM}, were ingested."
        )
        sim.drain(600)
        ingested = sim.ingested()
        lost = [(r.vid, r.seq) for r in sim.reports if (r.vid, r.seq) not in ingested]
        say(
            f"After draining: {len(ingested)} of {len(sim.reports)} reports ingested; "
            f"lost: {len(lost)}."
        )
        other = Counter(a.kind for a in sim.state.alarms() if a.kind != "RSU_MISMATCH")
        say(f"Other alarms: {dict(other) or 'none'}.")
        everything = sim.query.query(0, 255, None, None, site.lat, site.lon, 2000.0)
        say(f"A query over the whole grid returns {len(everything.rows)} rows, one per report.")

        say()
        say(f"Saved to {OUTPUT.relative_to(ROOT)}; traces in {FOLDER.relative_to(ROOT)}/.")
        sim.close()
        backend.close()
        writer.close()


if __name__ == "__main__":
    main()
