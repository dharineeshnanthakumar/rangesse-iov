"""End to end over HTTP on localhost (P2-M5): the cloud, the PCS and four RSUs as separate
processes, vehicles driving through the grid and handing over, and a DU querying by location.

Time is real here, with short T, A and Delta; the deterministic runs are in test_sim.py.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from rangesse.clients.du_client import DUClient
from rangesse.rsu.trace import TRACE_FIELDS, read_trace
from rangesse.sim.cluster import Cluster, drive
from rangesse.sim.layout import grid

CONFIG = {
    "flush_interval_s": 1.0,
    "n_flush": 64,
    "flush_timeout_s": 3.0,
    "resend_after_s": 3.0,
    "fresh_window_s": 5.0,
    "delta_s": 2.0,
    "n_min": 4,
    "k_min": 2,
    "b_max": 64,
    "s": 3,
    "fetch_timeout_s": 2.0,
    "gap_timeout_s": 60.0,
}


def test_phase2_end_to_end_over_http(tmp_path: Path) -> None:
    layout = grid(2, 2)
    with Cluster(tmp_path, layout, CONFIG) as cluster:
        reports = drive(cluster, vehicles=6, seconds=10.0, report_interval_s=1.0, seed=3)
        assert len(reports) >= 30
        assert len({r.rsu_id for r in reports}) >= 3  # vehicles handed over between RSUs
        centre_lat = sum(s.lat for s in layout.rsus) / 4
        centre_lon = sum(s.lon for s in layout.rsus) / 4
        du = DUClient(cluster.pcs_url, cluster.du_token)
        deadline = time.monotonic() + 20
        while True:  # flushes take up to T, then the PCS acks; the query reads RSUs too
            res = du.query_location(0, 255, centre_lat, centre_lon, 1000.0)
            if len(res.rows) == len(reports) or time.monotonic() > deadline:
                break
            time.sleep(0.5)
        assert res.incomplete_rsus == []
        got = sorted((r["vid"], r["data"]) for r in res.rows)
        assert got == sorted((r.vid, r.data) for r in reports)
        # One RSU's area only: its own records
        site = layout.rsus[0]
        near = du.query_location(0, 255, site.lat, site.lon, 1.0)
        assert near.rows and {r["rsu_id"] for r in near.rows} == {1}
        # Wait for the batching rule to build some indexes, then query again
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            stats = cluster.admin("GET", "/admin/stats")
            if stats["indexes"] > 0:
                break
            time.sleep(0.5)
        assert stats["indexes"] > 0
        again = du.query_location(0, 255, centre_lat, centre_lon, 1000.0)
        assert sorted((r["vid"], r["data"]) for r in again.rows) == got
        alarms = cluster.admin("GET", "/admin/alarms")["alarms"]
        assert [a["kind"] for a in alarms if a["kind"] != "STAGING_OVERFLOW"] == []
        du.close()
    # Each RSU's trace holds only its Section 11 fields; the cloud never sees an rsu_id
    for site in layout.rsus:
        records = read_trace(tmp_path / f"rsu{site.rsu_id}_trace.jsonl")
        assert records and all(tuple(r) == TRACE_FIELDS for r in records)
    cloud = (tmp_path / "cloud_trace.jsonl").read_text()
    assert cloud and all(json.loads(line) for line in cloud.splitlines())
    for r in reports:
        assert r.vid.hex() not in cloud and r.data.hex() not in cloud
