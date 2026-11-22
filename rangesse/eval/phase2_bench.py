"""Phase 2 experiments E6 to E8 (P2 §13.3), run by rangesse.eval.bench.

E6 freshness: the age of the newest record a query can see, vs T, with and without reading RSU
   buffers; staging memory per region and RSU buffer size vs traffic; time to the first index
   at quiet and busy RSUs vs n_min and k_min.
E7 location queries: latency vs r and the number of RSUs touched, against the direct_ingest
   single-partition baseline over the same records.
E8 ingest throughput: records per second through flush handling and per-region builds, with
   1, 2, 4 and 8 build workers, against the Phase 1 insert path; and the cost of sealing,
   opening and verifying one envelope.

Traffic comes from the deterministic simulation (rangesse.sim), so E6 and E7 are on simulated
time; E7 and E8 time real work on databases in the work directory (SQLite, on real storage).
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

import numpy as np

from rangesse import crypto, envelope
from rangesse.config import Config, phase1
from rangesse.crypto import HpkePrivateKey, MasterKeys, SigningKey
from rangesse.encoding import PAYLOAD_HEADER_LEN, TUPLE_LEN
from rangesse.pcs.core import PCS, Record
from rangesse.pcs.ingest import Ingest
from rangesse.pcs.query import LocationQuery
from rangesse.pcs.registry import Registry, RsuEntry
from rangesse.pcs.state import PCSState
from rangesse.sim.simulation import SimSettings, Simulation
from rangesse.storage.api import DictName, Pair, PayloadItem
from rangesse.storage.sqlite import SQLiteStorage
from rangesse.vehicle.client import Vehicle

if TYPE_CHECKING:
    from rangesse.eval.bench import Experiment, Profile


def _b() -> Any:
    """The bench module, imported when an experiment runs: bench imports this module, so a
    top-level import back would be circular (and under ``python -m`` load bench twice)."""
    from rangesse.eval import bench

    return bench


BASE = {
    "n_min": 8,
    "k_min": 3,
    "b_max": 256,
    "delta_s": 30.0,
    "s": 4,
    "flush_interval_s": 10.0,
    "resend_after_s": 30.0,
    "gap_timeout_s": 600.0,
}
STAGED_TUPLE_BYTES = TUPLE_LEN + 1024  # a staged row: the tuple and its P-byte payload


def p2_config(**kw: Any) -> Config:
    return Config(**{**BASE, **kw})


class NoRsuReads:
    """A fetcher for the PCS-only view of E6: every RSU answers with nothing."""

    def reachable(self, rsu: RsuEntry) -> bool:
        return True

    def fetch_unsent(self, rsu_id: int) -> list[bytes]:
        return []


def full_area(sim: Simulation) -> tuple[float, float, float]:
    """A point and radius covering every RSU of the simulation's grid."""
    lats = [s.lat for s in sim.layout.rsus]
    lons = [s.lon for s in sim.layout.rsus]
    lat, lon = (min(lats) + max(lats)) / 2, (min(lons) + max(lons)) / 2
    return lat, lon, sim.cfg.r_max_m


# --- E6 ---------------------------------------------------------------------------------------


def e6(profile: Profile, seed: int, folder: Path) -> Experiment:
    exp: Experiment = _b().Experiment(
        "E6_freshness", "Freshness vs T; staging memory vs traffic; first index"
    )
    exp.backends.add("memory (simulated time)")
    exp.seeds = {"simulation": seed}

    # (a) The age of the newest visible record vs T, with and without RSU reads
    for t_flush in profile.e6_T:
        cfg = p2_config(flush_interval_s=float(t_flush))
        exp.config(cfg)
        sim = Simulation(cfg, SimSettings(vehicles=profile.e6_vehicles, seed=seed))
        pcs_only = LocationQuery(sim.pcs, sim.state, sim.registry, sim.hpke, NoRsuReads())
        lat, lon, r = full_area(sim)
        ages: dict[str, list[float]] = {"rsu_reads": [], "pcs_only": []}
        gaps = np.random.default_rng(seed + 2)
        sim.run(60)
        while sim.clock.t < profile.e6_horizon_s:
            # Query at random phases of the flush cycle: a fixed gap that divides T would
            # always land just after a flush, when the RSU buffers are empty
            sim.run(float(gaps.integers(3, 18)))
            for mode, q in (("rsu_reads", sim.query), ("pcs_only", pcs_only)):
                rows = q.query(0, sim.cfg.m - 1, None, None, lat, lon, r).rows
                newest: dict[bytes, int] = {}
                for x in rows:
                    newest[x["vid"]] = max(newest.get(x["vid"], 0), x["ts"])
                now = sim.clock.ms()
                ages[mode] += [(now - ts) / 1000 for ts in newest.values()]
        for mode, xs in ages.items():
            exp.rows.append(
                {
                    "part": "freshness",
                    "T_s": t_flush,
                    "mode": mode,
                    "queries": len(xs),
                    "median_age_s": round(_b().median(xs), 2),
                    "p95_age_s": round(_b().p95(xs), 2),
                }
            )
        _b().progress(
            f"    E6 T={t_flush}: median age {round(_b().median(ages['rsu_reads']), 1)} s with "
            f"RSU reads, {round(_b().median(ages['pcs_only']), 1)} s without"
        )
        pcs_only.close()
        sim.close()

    # (b) Staging memory per region and RSU buffers vs traffic
    for vehicles in profile.e6_traffic:
        cfg = p2_config()
        sim = Simulation(cfg, SimSettings(vehicles=vehicles, seed=seed))
        regions = [s.rsu_id for s in sim.layout.rsus]
        staging: list[int] = []
        rsu_peak = 0
        while sim.clock.t < profile.e6_horizon_s:
            sim.run(5)
            staging += [sim.state.open_count(r) for r in regions]
            rsu_peak = max(rsu_peak, *(len(s.held()) for s in sim.rsu_states.values()))
        rate = len(sim.reports) / sim.clock.t
        exp.rows.append(
            {
                "part": "staging",
                "vehicles": vehicles,
                "records_per_s": round(rate, 2),
                "mean_staging_tuples_per_region": round(float(np.mean(staging)), 1),
                "max_staging_tuples_per_region": max(staging),
                "max_staging_kb_per_region": round(max(staging) * STAGED_TUPLE_BYTES / 1024, 1),
                "max_rsu_buffer_kb": round(rsu_peak * envelope.W_ENV / 1024, 1),
            }
        )
        sim.close()

    # (c) Time to the first index at quiet and busy RSUs, vs n_min and k_min
    for n_min, k_min in profile.e6_thresholds:
        cfg = p2_config(n_min=n_min, k_min=k_min, b_max=max(256, n_min))
        exp.config(cfg)
        sim = Simulation(cfg, SimSettings(vehicles=profile.e6_vehicles, seed=seed))
        first: dict[int, float] = {}
        while sim.clock.t < profile.e6_horizon_s:
            sim.run(5)
            for e in sim.state.manifest():
                first.setdefault(e.region_id, sim.clock.t)
        traffic = {s.rsu_id: 0 for s in sim.layout.rsus}
        for rep in sim.reports:
            traffic[rep.rsu_id] += 1
        cut = float(np.median(list(traffic.values())))
        for cls, members in (
            ("quiet", [r for r, n in traffic.items() if n <= cut]),
            ("busy", [r for r, n in traffic.items() if n > cut]),
        ):
            times = [first[r] for r in members if r in first]
            exp.rows.append(
                {
                    "part": "first_index",
                    "n_min": n_min,
                    "k_min": k_min,
                    "class": cls,
                    "regions": len(members),
                    "records_per_region": round(
                        float(np.mean([traffic[r] for r in members])) if members else 0.0, 1
                    ),
                    "median_first_index_s": round(_b().median(times), 1) if times else "",
                    "never_indexed": len(members) - len(times),
                }
            )
        sim.close()

    exp.columns = {
        "part": "freshness | staging | first_index",
        "T_s": "RSU flush interval T",
        "mode": "rsu_reads: the query reads RSU buffers (window reaching the present); "
        "pcs_only: the same query if RSUs held nothing, i.e. what the PCS alone holds",
        "median_age_s": "per vehicle: age of its newest record a full-area query returns "
        "(simulated s), over every query and vehicle",
        "records_per_s": "reports per simulated second over the whole grid",
        "max_staging_kb_per_region": f"tuples x {STAGED_TUPLE_BYTES} bytes (tuple + payload)",
        "max_rsu_buffer_kb": f"largest RSU buffer x W_env ({envelope.W_ENV} bytes)",
        "class": "quiet: regions with at most the median traffic; busy: the rest",
        "median_first_index_s": "simulated seconds until the region's first index",
        "never_indexed": "regions with no index by the end of the run",
    }
    exp.notes = [
        f"3 x 3 grid, {profile.e6_vehicles} vehicles reporting every 5 s, "
        f"{profile.e6_horizon_s:.0f} simulated seconds; Delta {BASE['delta_s']:.0f} s, "
        f"A {BASE['resend_after_s']:.0f} s.",
        "Freshness is measured per vehicle (its newest visible record), since across a whole "
        "fleet some vehicle has always just reported. With RSU reads a vehicle's newest record "
        "is visible as soon as an RSU holds it; without them it waits for the next flush (T).",
    ]
    exp.summary_columns = SUMMARY_COLUMNS["E6_freshness"]
    return exp


# --- E7 ---------------------------------------------------------------------------------------


class Counting:
    """Counts the cloud calls a query makes (searches, payloads fetched)."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.searches = 0
        self.payloads = 0

    def put_payloads(self, items: Sequence[PayloadItem]) -> None:
        self._inner.put_payloads(items)

    def get_payloads(self, rids: Sequence[bytes]) -> list[tuple[bytes, bytes | None]]:
        self.payloads += len(rids)
        result: list[tuple[bytes, bytes | None]] = self._inner.get_payloads(rids)
        return result

    def delete_payloads(self, rids: Sequence[bytes]) -> None:
        self._inner.delete_payloads(rids)

    def put_dict(self, index_id: bytes, name: DictName, entries: Sequence[Pair]) -> None:
        self._inner.put_dict(index_id, name, entries)

    def search(self, index_id: bytes, name: DictName, token: bytes) -> list[bytes]:
        self.searches += 1
        result: list[bytes] = self._inner.search(index_id, name, token)
        return result

    def dump_dict(self, index_id: bytes, name: DictName) -> list[Pair]:
        result: list[Pair] = self._inner.dump_dict(index_id, name)
        return result

    def delete_index(self, index_id: bytes) -> None:
        self._inner.delete_index(index_id)


def e7(profile: Profile, seed: int, folder: Path) -> Experiment:
    exp: Experiment = _b().Experiment(
        "E7_location", "Location query latency vs r, against direct_ingest"
    )
    exp.backends.add("sqlite (in-process, on disk)")
    exp.seeds = {"simulation": seed, "queries": seed + 1}
    tag = uuid.uuid4().hex[:8]
    cfg = p2_config()
    exp.config(cfg)
    cloud = SQLiteStorage(folder / f"e7-cs-{tag}.sqlite")
    counting = Counting(cloud)
    sim = Simulation(
        cfg,
        SimSettings(
            rows=profile.e7_grid, cols=profile.e7_grid, vehicles=profile.e7_vehicles, seed=seed
        ),
        store=counting,
    )
    sim.run(profile.e7_horizon_s)
    sim.drain(600)
    sim.pcs.build_all(force=True)
    sim.pcs.consolidate()
    now = sim.clock.ms()
    gen = np.random.default_rng(seed + 1)
    lats = [s.lat for s in sim.layout.rsus]
    lons = [s.lon for s in sim.layout.rsus]
    points = [
        (float(gen.uniform(min(lats), max(lats))), float(gen.uniform(min(lons), max(lons))))
        for _ in range(profile.e7_queries)
    ]
    ranges = [tuple(sorted(int(x) for x in gen.integers(0, cfg.m, 2))) for _ in points]
    l_ms = int(cfg.fresh_window * 1000)
    _b().progress(
        f"    E7: {len(sim.reports)} records on a {profile.e7_grid}x{profile.e7_grid} grid, "
        f"{len(sim.state.manifest())} indexes"
    )
    for r in profile.e7_r:
        for window, t2 in (("past", now - l_ms - 1), ("present", None)):
            samples: list[float] = []
            touched, regions, searches, rows = [], [], [], []
            for rep in range(profile.warmup + profile.repeats):
                for (lat, lon), (lo, hi) in zip(points, ranges, strict=True):
                    counting.searches = 0
                    start = time.perf_counter()
                    res = sim.query.query(lo, hi, None, t2, lat, lon, float(r))
                    took = time.perf_counter() - start
                    if rep >= profile.warmup:
                        s = sim.query.select(lat, lon, float(r))
                        samples.append(took)
                        touched.append(len(s))
                        regions.append(len({e.region_id for e in s}))
                        searches.append(counting.searches)
                        rows.append(len(res.rows))
            exp.rows.append(
                {
                    "mode": "location",
                    "window": window,
                    "r_m": r,
                    "mean_rsus_touched": round(float(np.mean(touched)), 2),
                    "mean_regions": round(float(np.mean(regions)), 2),
                    "mean_searches": round(float(np.mean(searches)), 1),
                    "mean_rows": round(float(np.mean(rows)), 1),
                    "median_ms": _b().ms(_b().median(samples)),
                    "p95_ms": _b().ms(_b().p95(samples)),
                    "samples": len(samples),
                }
            )
            _b().progress(
                f"    E7 r={r} {window}: median {_b().ms(_b().median(samples))} ms, "
                f"{np.mean(touched):.1f} RSUs"
            )

    # The direct_ingest baseline: the same records in one partition, Phase 1 query
    base_cfg = phase1(b_max=cfg.b_max, s=cfg.s, delta_s=cfg.delta_s)
    exp.config(base_cfg)
    base_cloud = SQLiteStorage(folder / f"e7-base-cs-{tag}.sqlite")
    base_counting = Counting(base_cloud)
    base_state = PCSState(folder / f"e7-base-pcs-{tag}.sqlite")
    base = PCS(base_cfg, MasterKeys.generate(), base_state, base_counting, clock_ms=lambda: now)
    records = [Record(r.vid, r.ts, r.speed, r.data) for r in sim.reports]
    for i in range(0, len(records), 1024):
        base.insert_many(records[i : i + 1024])
    while base.build_batch() is not None:
        pass
    base.consolidate()
    samples, searches, rows = [], [], []
    for rep in range(profile.warmup + profile.repeats):
        for lo, hi in ranges:
            base_counting.searches = 0
            start = time.perf_counter()
            result = base.query(lo, hi)
            took = time.perf_counter() - start
            if rep >= profile.warmup:
                samples.append(took)
                searches.append(base_counting.searches)
                rows.append(len(result))
    exp.rows.append(
        {
            "mode": "direct_ingest",
            "window": "all",
            "r_m": "",
            "mean_rsus_touched": "",
            "mean_regions": 1,
            "mean_searches": round(float(np.mean(searches)), 1),
            "mean_rows": round(float(np.mean(rows)), 1),
            "median_ms": _b().ms(_b().median(samples)),
            "p95_ms": _b().ms(_b().p95(samples)),
            "samples": len(samples),
        }
    )
    _b().progress(f"    E7 direct_ingest: median {_b().ms(_b().median(samples))} ms")
    base_state.close()
    base_cloud.close()
    sim.close()
    cloud.close()
    _b().remove_run_files(folder, tag)

    exp.columns = {
        "mode": "location: P2 §8 query; direct_ingest: the same records in one partition, "
        "Phase 1 query (no location)",
        "window": "past: t2 before now - L, no RSU is read; present: t2 open, every RSU in S "
        "is read (their buffers are empty after the drain, so this is the read's overhead)",
        "r_m": "query radius, metres",
        "mean_rsus_touched": "|S|: RSUs within r + coverage",
        "mean_searches": "cloud search calls per query",
        "mean_rows": "rows returned",
        "median_ms": "wall-clock latency, in-process, cloud on SQLite",
    }
    exp.notes = [
        f"{profile.e7_grid} x {profile.e7_grid} grid (500 m spacing, 300 m coverage), "
        f"{profile.e7_vehicles} vehicles, {profile.e7_horizon_s:.0f} simulated seconds, "
        f"then everything built and merged; {profile.e7_queries} random points and speed "
        "ranges per radius.",
        "The baseline answers the speed range over every record; a location query only over "
        "the regions it touches, so it returns fewer rows.",
    ]
    exp.summary_columns = SUMMARY_COLUMNS["E7_location"]
    return exp


# --- E8 ---------------------------------------------------------------------------------------


def _sealed_traffic(
    records: int, regions: int, vehicles_per_region: int, key: HpkePrivateKey, now_ms: int
) -> tuple[dict[int, list[bytes]], dict[bytes, bytes]]:
    """Sealed envelopes per RSU (one RSU per region), and each vehicle's public key."""
    vehicles = [
        Vehicle(f"E{i:07d}".encode(), SigningKey.generate(), key.public_bytes(), Config())
        for i in range(regions * vehicles_per_region)
    ]
    keys = {v.vid: v.public_key for v in vehicles}
    out: dict[int, list[bytes]] = {r + 1: [] for r in range(regions)}
    gen = np.random.default_rng(7)
    for i in range(records):
        region = i % regions
        v = vehicles[region * vehicles_per_region + int(gen.integers(vehicles_per_region))]
        p = v.record(now_ms, int(gen.integers(256)), bytes(16))
        out[region + 1].append(v.seal_copy(p, region + 1).wire)
    return out, keys


def e8(profile: Profile, seed: int, folder: Path) -> Experiment:
    exp: Experiment = _b().Experiment(
        "E8_ingest", "Ingest throughput vs build workers; envelope cost"
    )
    exp.backends.add("sqlite (in-process, on disk)")
    exp.seeds = {"traffic": 7}
    n, regions = profile.e8_records, profile.e8_regions
    now_ms = 1_800_000_000_000
    key = HpkePrivateKey.generate()
    _b().progress(f"    E8: sealing {n} envelopes for {regions} regions")
    traffic, vkeys = _sealed_traffic(n, regions, 8, key, now_ms)

    for workers in profile.e8_workers:
        cfg = p2_config(build_workers=workers, b_max=max(256, n // regions // 4), n_min=8, k_min=3)
        exp.config(cfg)
        tag = uuid.uuid4().hex[:8]
        state = PCSState(folder / f"e8-pcs-{tag}.sqlite")
        cloud = SQLiteStorage(folder / f"e8-cs-{tag}.sqlite")
        pcs = PCS(cfg, MasterKeys.generate(), state, cloud, clock_ms=lambda: now_ms)
        reg = Registry(state)
        for vid, pub in vkeys.items():
            reg.register_vehicle(vid, pub)
        entries = {}
        for r in traffic:
            reg.register_rsu(r, 12.9 + r / 100, 77.5, 300.0, r)
            e = reg.rsu(r)
            assert e is not None
            entries[r] = e
        ingest = Ingest(pcs, state, reg, key)
        start = time.perf_counter()
        for r, wires in traffic.items():
            for i in range(0, len(wires), 256):
                fid = uuid.uuid4().bytes
                ingest.flush(entries[r], r, fid, wires[i : i + 256])
        flush_s = time.perf_counter() - start
        start = time.perf_counter()
        while pcs.build_all(force=True):
            pass
        build_s = time.perf_counter() - start
        indexes = len(state.manifest())
        exp.rows.append(
            {
                "part": "throughput",
                "path": "phase2",
                "build_workers": workers,
                "records": n,
                "regions": regions,
                "indexes": indexes,
                "ingest_s": round(flush_s, 2),
                "build_s": round(build_s, 2),
                "records_per_s": round(n / (flush_s + build_s), 1),
                "build_records_per_s": round(n / build_s, 1),
            }
        )
        _b().progress(
            f"    E8 workers={workers}: {round(n / (flush_s + build_s))} records/s "
            f"(ingest {flush_s:.1f} s, build {build_s:.1f} s)"
        )
        state.close()
        cloud.close()
        _b().remove_run_files(folder, tag)

    # Phase 1: the DO insert path, one partition
    cfg1 = phase1(b_max=max(256, n // regions // 4))
    exp.config(cfg1)
    tag = uuid.uuid4().hex[:8]
    state = PCSState(folder / f"e8-p1-pcs-{tag}.sqlite")
    cloud = SQLiteStorage(folder / f"e8-p1-cs-{tag}.sqlite")
    pcs = PCS(cfg1, MasterKeys.generate(), state, cloud, clock_ms=lambda: now_ms)
    gen = np.random.default_rng(7)
    recs = [
        Record(
            f"E{int(gen.integers(regions * 8)):07d}".encode(),
            now_ms,
            int(gen.integers(256)),
            bytes(16),
        )
        for _ in range(n)
    ]
    start = time.perf_counter()
    for i in range(0, n, 256):
        pcs.insert_many(recs[i : i + 256])
    ins_s = time.perf_counter() - start
    start = time.perf_counter()
    while pcs.build_batch() is not None:
        pass
    build_s = time.perf_counter() - start
    exp.rows.append(
        {
            "part": "throughput",
            "path": "phase1",
            "build_workers": 1,
            "records": n,
            "regions": 1,
            "indexes": len(state.manifest()),
            "ingest_s": round(ins_s, 2),
            "build_s": round(build_s, 2),
            "records_per_s": round(n / (ins_s + build_s), 1),
            "build_records_per_s": round(n / build_s, 1),
        }
    )
    _b().progress(f"    E8 phase1: {round(n / (ins_s + build_s))} records/s")
    state.close()
    cloud.close()
    _b().remove_run_files(folder, tag)

    # The cost of one envelope
    v = Vehicle(b"E0000000", SigningKey.generate(), key.public_bytes(), Config())
    pub = v.public_key
    pendings = [v.record(now_ms, 50, bytes(64)) for _ in range(profile.e8_envelope_ops)]
    timings: dict[str, list[float]] = {
        k: [] for k in ("seal", "open_and_verify", "hpke_open", "ed25519_verify", "record_hash")
    }
    wires = []
    for p in pendings:
        t0 = time.perf_counter()
        c = v.seal_copy(p, 1)
        timings["seal"].append(time.perf_counter() - t0)
        wires.append(c.wire)
    for wire in wires:
        t0 = time.perf_counter()
        opened = envelope.open_envelope(wire, key, lambda _vid: pub)
        timings["open_and_verify"].append(time.perf_counter() - t0)
        t0 = time.perf_counter()
        pt = crypto.hpke_open(key, wire, envelope.HPKE_INFO)
        timings["hpke_open"].append(time.perf_counter() - t0)
        signed = pt[: envelope.SIGNED_LEN]
        t0 = time.perf_counter()
        crypto.ed25519_verify(pub, pt[envelope.SIGNED_LEN :], envelope.SIG_DOMAIN + signed)
        timings["ed25519_verify"].append(time.perf_counter() - t0)
        t0 = time.perf_counter()
        envelope.record_hash(opened.body)
        timings["record_hash"].append(time.perf_counter() - t0)
    for op, xs in timings.items():
        exp.rows.append(
            {
                "part": "envelope",
                "op": op,
                "samples": len(xs),
                "median_us": round(_b().median(xs) * 1e6, 1),
                "p95_us": round(_b().p95(xs) * 1e6, 1),
            }
        )

    exp.columns = {
        "part": "throughput | envelope",
        "path": "phase2: flushes of 256 envelopes through Ingest, then per-region builds; "
        "phase1: the DO insert path in chunks of 256, then builds",
        "ingest_s": "flush handling (open, verify, chain, stage, commit) or DO inserts",
        "build_s": "every region built (force_batch), each with up to build_workers at once",
        "records_per_s": "records / (ingest_s + build_s)",
        "op": "seal: sign + HPKE seal (vehicle); open_and_verify: 7.2 steps 1-2 at the PCS",
    }
    exp.notes = [
        f"{n} records over {regions} regions (8 vehicles each); PCS state and cloud on SQLite "
        "on the work directory. Envelopes are sealed before timing starts.",
        "Build workers run in threads; the scheme's AES, HMAC and HKDF calls are short, so "
        "the Python interpreter lock limits how much parallel builds can gain.",
        f"Payload header {PAYLOAD_HEADER_LEN} bytes; envelope {envelope.W_ENV} bytes.",
    ]
    exp.summary_columns = SUMMARY_COLUMNS["E8_ingest"]
    return exp


SUMMARY_COLUMNS: dict[str, list[str]] = {
    "E6_freshness": [
        "part",
        "T_s",
        "mode",
        "median_age_s",
        "p95_age_s",
        "vehicles",
        "records_per_s",
        "mean_staging_tuples_per_region",
        "max_staging_kb_per_region",
        "max_rsu_buffer_kb",
        "n_min",
        "k_min",
        "class",
        "median_first_index_s",
        "never_indexed",
    ],
    "E7_location": [
        "mode",
        "window",
        "r_m",
        "mean_rsus_touched",
        "mean_regions",
        "mean_searches",
        "mean_rows",
        "median_ms",
        "p95_ms",
    ],
    "E8_ingest": [
        "part",
        "path",
        "build_workers",
        "records",
        "indexes",
        "ingest_s",
        "build_s",
        "records_per_s",
        "op",
        "median_us",
        "p95_us",
    ],
}
