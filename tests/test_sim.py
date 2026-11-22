"""The simulation (P2 §13.1) and §13.2 test 12: every injected RSU fault is either recovered
or raises an alarm within G.

Everything runs in one process on simulated time, so each test is deterministic and fast.
"""

from __future__ import annotations

import itertools
from collections.abc import Iterator
from pathlib import Path

import numpy as np
import pytest

from rangesse.config import Config
from rangesse.datagen.speeds import segment_speed
from rangesse.pcs.query import haversine_m
from rangesse.sim import loader
from rangesse.sim.faults import Fault
from rangesse.sim.layout import grid
from rangesse.sim.simulation import SimSettings, Simulation

G_S = 120.0


def cfg(**kw: object) -> Config:
    base: dict[str, object] = {
        "n_min": 8,
        "k_min": 3,
        "b_max": 64,
        "delta_s": 30.0,
        "s": 4,
        "gap_timeout_s": G_S,
    }
    return Config(**{**base, **kw})  # type: ignore[arg-type]


@pytest.fixture
def sim() -> Iterator[Simulation]:
    s = Simulation(cfg(), SimSettings(vehicles=10, seed=7))
    yield s
    s.close()


# --- Layout ---------------------------------------------------------------------------------


def test_grid_layout() -> None:
    lay = grid(3, 4, highway_rows=(0,), highway_cols=(3,))
    assert [r.rsu_id for r in lay.rsus] == list(range(1, 13))
    assert len(lay.segments) == 3 * 3 + 2 * 4
    a, b = lay.rsus[0], lay.rsus[1]
    assert haversine_m(a.lat, a.lon, b.lat, b.lon) == pytest.approx(500, rel=2e-3)
    assert lay.road((0, 0), (0, 1)) == "highway" and lay.road((1, 0), (1, 1)) == "urban"
    assert lay.road((0, 3), (1, 3)) == "highway" and lay.road((0, 2), (1, 2)) == "urban"
    with pytest.raises(ValueError):
        grid(1, 1)
    with pytest.raises(ValueError):
        grid(2, 2, spacing_m=500, coverage_m=200)  # roads would have gaps


def test_every_road_point_is_covered_and_neighbours_overlap() -> None:
    lay = grid(3, 3)
    for seg in lay.segments:
        (ax, ay), (bx, by) = lay.xy_of(seg.a), lay.xy_of(seg.b)
        for f in np.linspace(0, 1, 21):
            lat, lon = lay.latlon(ax + (bx - ax) * f, ay + (by - ay) * f)
            here = lay.covering(lat, lon)
            assert here, (seg, f)
            if 0.45 <= f <= 0.55:
                assert len(here) == 2  # the middle of a segment: two RSUs (handover zone)


def test_segment_speeds_follow_the_phase1_mixture() -> None:
    gen = np.random.default_rng(3)
    urban = [segment_speed(gen, "urban") for _ in range(4000)]
    highway = [segment_speed(gen, "highway") for _ in range(4000)]
    jam_u = np.mean([s < 15 for s in urban])
    assert 0.2 < jam_u < 0.4  # congestion share 0.20 / (0.45 + 0.20)
    assert 37 < np.median([x for x in urban if x >= 15]) < 45  # urban mean 40
    assert 80 < np.median([x for x in highway if x >= 20]) < 115  # limits 80 to 120, minus 3
    with pytest.raises(ValueError):
        segment_speed(gen, "dirt")


# --- Vehicles ---------------------------------------------------------------------------------


def test_runs_are_deterministic() -> None:
    def run() -> list[tuple[bytes, int, int, int, int]]:
        s = Simulation(cfg(), SimSettings(vehicles=6, seed=11))
        s.run(120)
        out = [(r.vid, r.seq, r.ts, r.speed, r.rsu_id) for r in s.reports]
        s.close()
        return out

    first = run()
    assert first and first == run()


def test_each_report_goes_to_the_nearest_rsu_in_coverage(sim: Simulation) -> None:
    sim.run(400)
    for r in sim.reports:
        assert sim.layout.covering(r.lat, r.lon)[0].rsu_id == r.rsu_id
    by_vehicle: dict[bytes, set[int]] = {}
    for r in sim.reports:
        by_vehicle.setdefault(r.vid, set()).add(r.rsu_id)
    assert all(len(rsus) >= 2 for rsus in by_vehicle.values())  # every vehicle handed over


def test_a_radio_session_lasts_one_rsu_visit(sim: Simulation) -> None:
    """A vehicle holds a session only for RSUs covering it, and a new visit gets a new one."""
    seen: dict[tuple[bytes, int], set[str]] = {}
    for _ in range(400):
        sim.step()
        for v in sim.vehicles:
            lat, lon = v.position()
            assert set(v.sessions) == {r.rsu_id for r in sim.layout.covering(lat, lon)}
            for rsu_id, session in v.sessions.items():
                seen.setdefault((v.vid, rsu_id), set()).add(session)
                assert v.vid.hex() not in session
    assert any(len(sessions) >= 2 for sessions in seen.values())  # a revisit, a new session
    traced = {
        rec["session"] for t in sim.traces.values() for rec in t.records if rec["event"] == "submit"
    }
    assert traced <= {x for ss in seen.values() for x in ss}


def test_reported_speeds_follow_the_road_type(sim: Simulation) -> None:
    """Row 0 is a highway: reports on it are faster than urban ones."""
    sim.run(600)
    lat0 = sim.layout.origin[0]
    highway = [r.speed for r in sim.reports if abs(r.lat - lat0) < 1e-9 and r.speed >= 20]
    urban = [r.speed for r in sim.reports if abs(r.lat - lat0) >= 1e-9 and r.speed >= 15]
    assert len(highway) > 20 and len(urban) > 100
    assert np.median(highway) > np.median(urban) + 30


# --- A clean run ---------------------------------------------------------------------------


def test_clean_run_ingests_everything(sim: Simulation) -> None:
    sim.run(300)
    assert sim.drain(300)
    ingested = sim.ingested()
    assert {(r.vid, r.seq) for r in sim.reports} == set(ingested)
    # Each record was ingested through the RSU its first copy went to: the nearest in coverage
    assert all(ingested[(r.vid, r.seq)] == r.rsu_id for r in sim.reports)
    assert sim.state.alarms() == []
    for e in sim.state.manifest():  # one region per RSU, every index qualifies
        assert 1 <= e.region_id <= 9 and e.meta.n >= sim.cfg.n_min
    centre = sim.layout.rsus[4]
    res = sim.query.query(0, 255, None, None, centre.lat, centre.lon, 2000.0)
    assert len(res.rows) == len(sim.reports)
    near = sim.query.query(0, 255, None, None, centre.lat, centre.lon, 1.0)
    assert {row["rsu_id"] for row in near.rows} == {5}
    assert len(near.rows) == sum(1 for rsu in ingested.values() if rsu == 5)


# --- Test 12: faulty RSUs ----------------------------------------------------------------------


def lost_and_alarmed(sim: Simulation) -> tuple[list[tuple[bytes, int]], list[tuple[bytes, int]]]:
    """Reports never ingested, split into those a GAP_TIMEOUT alarm names (raised within G of
    the gap opening) and those no alarm names."""
    ingested = sim.ingested()
    with sim.state.reader() as db:
        opened = {
            (bytes(v), s): t
            for v, s, t in db.execute("SELECT vid, seq, opened_at FROM gaps").fetchall()
        }
    alarms = {(a.vid, a.seq): a.time_ms for a in sim.state.alarms() if a.kind == "GAP_TIMEOUT"}
    alarmed, silent = [], []
    for r in sim.reports:
        key = (r.vid, r.seq)
        if key in ingested:
            continue
        if key in alarms:
            assert alarms[key] - opened[key] <= (G_S + 1) * 1000, "alarm later than G"
            alarmed.append(key)
        else:
            silent.append(key)
    return alarmed, silent


def fault_alarms(sim: Simulation) -> list[str]:
    """Alarm kinds, without STAGING_OVERFLOW: over ten simulated minutes a quiet corner region
    can collect B_max tuples from fewer than k_min vehicles, which is that alarm's job."""
    return [a.kind for a in sim.state.alarms() if a.kind != "STAGING_OVERFLOW"]


def run_with(fault: Fault, seed: int = 7, rsu: int = 5) -> Simulation:
    s = Simulation(cfg(), SimSettings(vehicles=10, seed=seed, faults={rsu: fault}))
    s.run(600)
    s.drain(600)
    return s


@pytest.mark.parametrize("seed", [7, 8])
def test_dropped_envelopes_are_recovered_by_resends(seed: int) -> None:
    s = run_with(Fault(drop=1.0), seed)
    assert s.nodes[5].dropped > 50  # type: ignore[attr-defined]
    assert set(s.ingested()) == {(r.vid, r.seq) for r in s.reports}
    assert fault_alarms(s) == []
    s.close()


@pytest.mark.parametrize("seed", [7, 8])
def test_lost_envelopes_raise_gap_timeout_within_g(seed: int) -> None:
    """With no resends (max_resends = 0), what the faulty RSU drops is lost. Each loss is
    alarmed within G of its gap opening, except losses in a vehicle's tail, which no later
    ingested seq reveals (SPEC-QUESTION 64)."""
    s = Simulation(
        cfg(max_resends=0),
        SimSettings(vehicles=10, seed=seed, faults={5: Fault(drop=1.0)}),
    )
    s.run(600)
    s.drain(600)
    s.run(G_S + 2, sending=False)  # every gap opened by now has had G to raise its alarm
    dropped = s.nodes[5].dropped  # type: ignore[attr-defined]
    alarmed, silent = lost_and_alarmed(s)
    assert dropped > 50 and len(alarmed) + len(silent) == dropped
    assert len(alarmed) > 40
    # A loss no alarm names is always in a vehicle's tail: nothing after it was ingested
    ingested = s.ingested()
    for vid, seq in silent:
        assert not any(v == vid and q > seq for v, q in ingested), (vid, seq)
    assert set(fault_alarms(s)) == {"GAP_TIMEOUT"}
    s.close()


def test_delayed_flushes_are_recovered() -> None:
    s = run_with(Fault(flush_delay_s=90.0))
    assert set(s.ingested()) == {(r.vid, r.seq) for r in s.reports}
    assert fault_alarms(s) == []
    # The delay took effect: RSU 5's flushes are at least 90 s apart (10 s without it)
    sent = [r["time"] for r in s.traces[5].records if r["event"] == "flush_sent"]
    assert len(sent) >= 3 and min(b - a for a, b in itertools.pairwise(sent)) >= 90
    s.close()


def test_replayed_envelopes_are_harmless() -> None:
    s = run_with(Fault(replay=True))
    assert set(s.ingested()) == {(r.vid, r.seq) for r in s.reports}
    assert fault_alarms(s) == []
    centre = s.layout.rsus[4]
    res = s.query.query(0, 255, None, None, centre.lat, centre.lon, 2000.0)
    assert len(res.rows) == len(s.reports)  # nothing twice
    # Replays happened: one envelope went out in two different flushes of RSU 5
    flushes_of: dict[str, set[str]] = {}
    for rec in s.traces[5].records:
        if rec["event"] == "flush_sent":
            for d in rec["digests"]:
                flushes_of.setdefault(d, set()).add(rec["flush_id"])
    assert sum(1 for f in flushes_of.values() if len(f) >= 2) > 10
    s.close()


def test_withheld_envelopes_are_missed_then_ingested() -> None:
    """#50: the query misses them without notice; they are ingested later."""
    s = Simulation(cfg(), SimSettings(vehicles=10, seed=7, faults={5: Fault(withhold=1.0)}))
    centre = s.layout.rsus[4]
    missed = 0
    for _ in range(60):
        s.run(5)
        held = {d for d, _ in s.rsu_states[5].held()}
        in_transit = {
            (v.vid, p.seq)
            for v in s.vehicles
            for p in v.client.unacked()
            if any(c.digest in held for c in p.copies)
        } - set(s.ingested())
        res = s.query.query(0, 255, None, None, centre.lat, centre.lon, 1.0)
        assert res.incomplete_rsus == []  # nothing tells the DU
        shown = {(row["vid"], row["data"]) for row in res.rows}
        by_key = {(r.vid, r.seq): r.data for r in s.reports}
        for key in in_transit:
            assert (key[0], by_key[key]) not in shown  # withheld: not in the result
        missed += len(in_transit)
    assert missed > 0
    s.drain(600)
    assert set(s.ingested()) == {(r.vid, r.seq) for r in s.reports}
    s.close()


def test_forwarding_another_rsus_envelopes_raises_rsu_mismatch() -> None:
    s = run_with(Fault(forward_from=4))
    kinds = fault_alarms(s)
    assert kinds and set(kinds) == {"RSU_MISMATCH"}
    mismatches = [a for a in s.state.alarms() if a.kind == "RSU_MISMATCH"]
    assert {a.rsu_id for a in mismatches} == {5}
    first = min(a.time_ms for a in mismatches)
    assert first - s.settings.start_ms <= G_S * 1000  # raised within G of the run's start
    assert set(s.ingested()) == {(r.vid, r.seq) for r in s.reports}  # the victim delivered
    s.close()


# --- Real data: the CSV loader ------------------------------------------------------------------


def test_csv_loader_maps_rows_to_the_nearest_rsu(tmp_path: Path) -> None:
    lay = grid(2, 2)
    a, d = lay.rsus[0], lay.rsus[3]
    start = 1_800_000_000_000
    csv_path = tmp_path / "trace.csv"
    csv_path.write_text(
        "vid,ts,lat,lon,speed\n"
        f"car1,{start + 2000},{a.lat + 0.0001},{a.lon},42.4\n"
        f"car2,{start + 1000},{d.lat},{d.lon - 0.0001},300\n"
        f"car1,{start + 9000},{d.lat + 0.01},{d.lon},-5\n"  # far away: still the nearest RSU
    )
    rows = loader.load(csv_path, lay)
    assert [(r.vid, r.ts - start, r.speed, r.rsu_id) for r in rows] == [
        (b"car2\x00\x00\x00\x00", 1000, 255, 4),
        (b"car1\x00\x00\x00\x00", 2000, 42, 1),
        (b"car1\x00\x00\x00\x00", 9000, 0, 4),
    ]
    for bad in ("vid,ts,lat,speed\nx,1,2,3\n", "vid,ts,lat,lon,speed\ntoolongvid,1,0,0,1\n",
                "vid,ts,lat,lon,speed\nx,1,95,0,1\n"):  # fmt: skip
        csv_path.write_text(bad)
        with pytest.raises(ValueError):
            loader.load(csv_path, lay)


def test_replaying_a_csv_ingests_every_row(tmp_path: Path) -> None:
    s = Simulation(cfg(n_min=2, k_min=2), SimSettings(rows=2, cols=2, vehicles=0, seed=1))
    start = s.settings.start_ms
    gen = np.random.default_rng(5)
    lines = ["vid,ts,lat,lon,speed"]
    for i in range(60):
        site = s.layout.rsus[int(gen.integers(4))]
        lines.append(
            f"car{i % 4},{start + 1000 * (i + 1)},{site.lat},{site.lon},{gen.integers(120)}"
        )
    path = tmp_path / "t.csv"
    path.write_text("\n".join(lines) + "\n")
    rows = loader.load(path, s.layout)
    sent = s.replay(rows, max_seconds=600)
    assert len(sent) == 60
    ingested = s.ingested()
    assert {(r.vid, r.seq) for r in sent} == set(ingested)
    assert [ingested[(r.vid, r.seq)] for r in sent] == [r.rsu_id for r in sent]
    s.close()
