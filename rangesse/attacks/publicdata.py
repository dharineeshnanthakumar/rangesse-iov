"""Harness side: builds the public knowledge an attack is granted (A §2), never from the
attacked run's ground truth.

The matched speed prior (A §4) comes from an independent simulation with the same settings and
another seed (SPEC-QUESTION 77). The mismatched prior comes from the Phase 1 generator with a
different road-type mix and a skew. Its parameters are stated here and not tuned.
"""

from __future__ import annotations

import dataclasses
import shutil
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import numpy as np

from rangesse.attacks.prior import A2Prior
from rangesse.attacks.vehicle import M_BINS, m_bin
from rangesse.datagen.speeds import generate

TABLE = 1000  # quantile table entries
WORKLOAD_SHAPE = "threshold queries for speeding are common"
# The mismatched prior: more highway traffic than the simulation's grid, and skewed
MISMATCHED_WEIGHTS = (0.30, 0.50, 0.20)  # urban, highway, congestion
MISMATCHED_SKEW = 0.25
MISMATCHED_N = 200_000


def quantile_table(speeds: Sequence[float] | np.ndarray, size: int = TABLE) -> tuple[float, ...]:
    """The empirical quantiles at (j + 0.5) / size, j = 0 .. size - 1."""
    values = np.sort(np.asarray(speeds, dtype=float))
    if len(values) == 0:
        raise ValueError("no speeds")
    u = (np.arange(size) + 0.5) / size
    return tuple(float(v) for v in np.quantile(values, u))


PROFILE_QUERIES = 20_000


def touch_profile(workload: str, seed: int, m: int = 256) -> tuple[float, ...]:
    """The workload's general shape as numbers (SPEC-QUESTION 86): for each speed value v, the
    share of queries whose range contains v, over a fresh draw of the workload's own generator
    (``uniform``, ``realistic`` or ``fixed:R``), never the attacked run's queries."""
    from rangesse.eval.trace_export import workload_from

    w = workload_from(workload, PROFILE_QUERIES, seed, m)
    counts = np.zeros(m)
    for q in w.queries:
        counts[q.lo : q.hi + 1] += 1
    return tuple(float(c) for c in counts / len(w.queries))


def simulated_reports(
    settings: Any, seconds: float, seed: int, work: Path
) -> list[tuple[int, str]]:
    """(speed, road type) of every report of a simulation with these settings and this seed
    (a fresh run, not the attacked one)."""
    from rangesse.config import Config
    from rangesse.sim.simulation import Simulation

    folder = work / f"sim-{uuid.uuid4().hex[:8]}"  # a fresh one each time
    folder.mkdir(parents=True)
    sim = Simulation(Config(), dataclasses.replace(settings, seed=seed), folder=folder)
    sim.run(seconds)
    out = [(int(min(r.speed, 255)), r.road) for r in sim.reports]
    sim.close()
    shutil.rmtree(folder, ignore_errors=True)
    return out


def simulated_visit_reports(
    settings: Any, seconds: float, seed: int, work: Path
) -> list[tuple[str, float, int, str, int]]:
    """(vid, time s, speed, road type, RSU) of every report of a simulation with these settings
    and this seed (a fresh run, not the attacked one): the public calibration data."""
    from rangesse.config import Config
    from rangesse.sim.simulation import Simulation

    folder = work / f"sim-{uuid.uuid4().hex[:8]}"
    folder.mkdir(parents=True)
    sim = Simulation(Config(), dataclasses.replace(settings, seed=seed), folder=folder)
    sim.run(seconds)
    out = [
        (r.vid.hex(), r.ts / 1000.0, int(min(r.speed, 255)), r.road, int(r.rsu_id))
        for r in sim.reports
    ]
    sim.close()
    shutil.rmtree(folder, ignore_errors=True)
    return out


# A3's fitted baseline (SPEC-QUESTION 95): visits binned by m (vehicle.M_BINS)
POSTED = {"urban": 50, "highway": 100}


def speeding_by_m(
    reports: Sequence[tuple[str, float, int, str, int]], interval_s: float, window_s: float
) -> dict[str, tuple[float, ...]]:
    """P(a visit is speeding | road type of its first record, m bin), from the calibration
    simulation, for the per-road definition (keys "urban", "highway") and the ">= 100 km/h"
    one ("rare"). A visit is a vehicle's run of reports at one RSU (gaps up to two intervals),
    cut into windows of ``window_s``; m = its presence / the report interval. Each bin is
    smoothed towards its road type's overall visit rate (two pseudo-visits)."""
    runs: dict[tuple[str, int], list[list[tuple[float, int, str]]]] = {}
    for vid, t, speed, road, rsu in sorted(reports):
        visits = runs.setdefault((vid, rsu), [])
        if visits and t - visits[-1][-1][0] <= 2 * interval_s:
            visits[-1].append((t, speed, road))
        else:
            visits.append([(t, speed, road)])
    counts: dict[str, list[list[int]]] = {
        k: [[0, 0] for _ in M_BINS] for k in ("urban", "highway", "rare")
    }
    for visits in runs.values():
        for visit in visits:
            start = visit[0][0]
            chunks: dict[int, list[tuple[float, int, str]]] = {}
            for x in visit:
                chunks.setdefault(int((x[0] - start) // window_s), []).append(x)
            for xs in chunks.values():
                m = max(1, round((xs[-1][0] - xs[0][0] + interval_s) / interval_s))
                b = m_bin(m)
                road = xs[0][2]
                hit = any(sp > POSTED.get(rd, 50) for _, sp, rd in xs)
                counts[road if road in POSTED else "urban"][b][0] += int(hit)
                counts[road if road in POSTED else "urban"][b][1] += 1
                counts["rare"][b][0] += int(any(sp >= 100 for _, sp, _ in xs))
                counts["rare"][b][1] += 1
    out = {}
    for key, bins in counts.items():
        k_all, n_all = sum(k for k, _ in bins), sum(n for _, n in bins)
        rate = (k_all + 1) / (n_all + 2)
        out[key] = tuple((k + 2 * rate) / (n + 2) for k, n in bins)
    return out


def simulated_speeds(settings: Any, seconds: float, seed: int, work: Path) -> list[int]:
    return [s for s, _ in simulated_reports(settings, seconds, seed, work)]


def road_speeding_rates(reports: Sequence[tuple[int, str]]) -> dict[str, float]:
    """Public statistics for A3's baseline (SPEC-QUESTION 88, 91): the share of records over the
    posted limit per road type (50 km/h urban, 100 km/h highway), and of records >= 100 km/h
    over all roads ("rare", the original definition)."""
    out: dict[str, float] = {}
    for road, limit in (("urban", 50), ("highway", 100)):
        speeds = [s for s, r in reports if r == road]
        out[road] = sum(1 for s in speeds if s > limit) / len(speeds) if speeds else 0.0
    out["rare"] = sum(1 for s, _ in reports if s >= 100) / len(reports) if reports else 0.0
    return out


def matched_prior(
    settings: Any, seconds: float, seed: int, work: Path, workload: str = "uniform"
) -> A2Prior:
    return matched_prior_from(simulated_speeds(settings, seconds, seed, work), seed, workload)


def matched_prior_from(speeds: Sequence[int], seed: int, workload: str) -> A2Prior:
    """The matched prior from report speeds of an independent simulation (seed ``seed``)."""
    return A2Prior(
        speed_quantiles=quantile_table(speeds),
        prior_source=f"matched: {len(speeds)} report speeds of an independent simulation "
        f"with the same settings, seed {seed}",
        workload_shape=f"{WORKLOAD_SHAPE}; workload {workload}",
        workload_touch_profile=touch_profile(workload, seed),
    )


def mismatched_prior(seed: int, workload: str = "uniform") -> A2Prior:
    data = generate(MISMATCHED_N, seed=seed, skew=MISMATCHED_SKEW, weights=MISMATCHED_WEIGHTS)
    return A2Prior(
        speed_quantiles=quantile_table(np.clip(data.speeds, 0, 255)),
        prior_source=f"mismatched: Phase 1 generator, weights {MISMATCHED_WEIGHTS}, "
        f"skew {MISMATCHED_SKEW}, seed {seed}",
        workload_shape=f"{WORKLOAD_SHAPE}; workload {workload}",
        workload_touch_profile=touch_profile(workload, seed),
    )


NEIGHBOUR_RANGE_M = 1500.0  # RSUs within this distance count as an RSU's neighbours


def a6_prior(settings: Any, rsu_id: int) -> Any:
    """What an RSU knows about its surroundings (A §2, SPEC-QUESTION 72): its own position and
    coverage, the roads through it, and the positions of the RSUs around it. From the public
    road layout, never from a run's ground truth."""
    from rangesse.attacks.prior import A6Prior
    from rangesse.sim.layout import grid

    layout = grid(
        settings.rows,
        settings.cols,
        settings.spacing_m,
        settings.coverage_m,
        highway_rows=settings.highway_rows,
    )
    site = next(s for s in layout.rsus if s.rsu_id == rsu_id)

    def latlon(node: Any) -> tuple[float, float]:
        return layout.latlon(*layout.xy_of(node))

    roads = tuple(
        (latlon(seg.a), latlon(seg.b)) for seg in layout.segments if site.node in (seg.a, seg.b)
    )
    sx, sy = layout.xy_of(site.node)
    neighbours = tuple(
        (s.rsu_id, s.lat, s.lon)
        for s in layout.rsus
        if s.rsu_id != rsu_id
        and ((layout.xy_of(s.node)[0] - sx) ** 2 + (layout.xy_of(s.node)[1] - sy) ** 2) ** 0.5
        <= NEIGHBOUR_RANGE_M
    )
    return A6Prior(
        rsu_id=rsu_id,
        lat=site.lat,
        lon=site.lon,
        coverage_m=site.coverage_m,
        roads=roads,
        neighbours=neighbours,
    )
