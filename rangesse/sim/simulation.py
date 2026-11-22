"""A deterministic, accelerated simulation of Phase 2 in one process (P2 §13.1).

Simulated time drives everything: the PCS's clocks, every RSU's clock and every vehicle's
clock read one ``SimClock``, which advances ``step_s`` per step. Each step moves the vehicles
(reports, ack polls, resends), ticks every RSU (flushes), and once per simulated second runs
the PCS scheduler's work: the batching rule, consolidation, cleanup and the gap-timeout check.

Vehicles, RSUs and the PCS talk through the same code paths as over HTTP (``Vehicle``,
``RsuNode``, ``Ingest.flush``, ``LocationQuery``), with the network replaced by direct calls.
Movement, speeds, sessions and faults come from one seeded generator, so a run is reproducible:
keys, k_ack, HPKE ephemeral keys, handles and rids still use the CSPRNG, which changes bytes but
never what happens.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from rangesse.config import Config
from rangesse.crypto import HpkePrivateKey, MasterKeys, SigningKey
from rangesse.envelope import AckStatus
from rangesse.pcs.core import PCS
from rangesse.pcs.ingest import Ingest
from rangesse.pcs.query import LocationQuery
from rangesse.pcs.registry import Registry, RsuEntry
from rangesse.pcs.state import PCSState
from rangesse.rsu.node import RsuNode
from rangesse.rsu.state import RsuState
from rangesse.rsu.trace import RsuTrace
from rangesse.sim.faults import Fault, FaultyRsu
from rangesse.sim.layout import Layout, grid
from rangesse.sim.loader import TraceRow
from rangesse.sim.vehicles import Report, SimVehicle, encode_position, place
from rangesse.storage.api import StorageAPI
from rangesse.storage.memory import MemoryStorage
from rangesse.vehicle.client import Vehicle


@dataclass(frozen=True)
class SimSettings:
    rows: int = 3
    cols: int = 3
    spacing_m: float = 500.0
    coverage_m: float = 300.0
    highway_rows: tuple[int, ...] = (0,)
    vehicles: int = 10
    report_interval_s: float = 5.0
    step_s: float = 1.0
    seed: int = 1
    start_ms: int = 1_800_000_000_000
    faults: Mapping[int, Fault] = field(default_factory=dict)


class SimClock:
    def __init__(self, start_ms: int) -> None:
        self.start_ms = start_ms
        self.t = 0.0  # simulated seconds since the start

    def seconds(self) -> float:
        return self.t

    def ms(self) -> int:
        return self.start_ms + round(self.t * 1000)


class InProcessLink:
    """RSU to PCS flush as a direct call, as the RSU its registry entry names."""

    def __init__(self, ingest: Ingest, entry: RsuEntry) -> None:
        self._ingest, self._entry = ingest, entry

    def flush(self, rsu_id: int, flush_id: bytes, envelopes: Sequence[bytes]) -> list[bytes]:
        return self._ingest.flush(self._entry, rsu_id, flush_id, envelopes)


class InProcessFetcher:
    """PCS to RSU fetch_unsent as a direct call; ``down`` RSUs fail."""

    def __init__(self, nodes: Mapping[int, RsuNode]) -> None:
        self._nodes = nodes
        self.down: set[int] = set()
        self.calls: list[int] = []

    def reachable(self, rsu: RsuEntry) -> bool:
        return rsu.rsu_id in self._nodes

    def fetch_unsent(self, rsu_id: int) -> list[bytes]:
        self.calls.append(rsu_id)
        if rsu_id in self.down:
            raise ConnectionError("RSU unreachable")
        return self._nodes[rsu_id].fetch_unsent()


class Radio:
    """Vehicle to RSU as a direct call, with this vehicle's session for each RSU. A faulty RSU
    set to forward_from overhears submissions to its victim."""

    def __init__(self, sim: Simulation, vehicle: SimVehicle | None = None) -> None:
        self._sim, self._v = sim, vehicle

    def _session(self, rsu_id: int) -> str | None:
        return None if self._v is None else self._v.sessions.get(rsu_id)

    def submit(self, rsu_id: int, wire: bytes) -> bytes:
        d = self._sim.nodes[rsu_id].submit(wire, self._session(rsu_id))
        self._sim.submitted.setdefault(d, (rsu_id, wire))
        for spy in self._sim.spies.get(rsu_id, []):
            spy.overhear(wire)
        return d

    def get_ack(self, rsu_id: int, digest: bytes) -> bytes | None:
        return self._sim.nodes[rsu_id].get_ack(digest, self._session(rsu_id))


class Simulation:
    def __init__(
        self,
        cfg: Config,
        settings: SimSettings,
        store: StorageAPI | None = None,
        folder: Path | None = None,
        keys: MasterKeys | None = None,
    ) -> None:
        self.cfg, self.settings = cfg, settings
        self.clock = SimClock(settings.start_ms)
        self.layout: Layout = grid(
            settings.rows,
            settings.cols,
            settings.spacing_m,
            settings.coverage_m,
            highway_rows=settings.highway_rows,
        )
        self.store = MemoryStorage() if store is None else store
        self.folder = folder

        def path(name: str) -> str | Path:
            return ":memory:" if folder is None else folder / name

        self.state = PCSState(path("pcs.sqlite"))
        self.pcs = PCS(
            cfg,
            MasterKeys.generate() if keys is None else keys,
            self.state,
            self.store,
            clock_ms=self.clock.ms,
            monotonic=lambda: 1000.0 + self.clock.seconds(),
        )
        self.registry = Registry(self.state, clock_ms=self.clock.ms)
        self.hpke = HpkePrivateKey.generate()
        self.ingest = Ingest(self.pcs, self.state, self.registry, self.hpke)

        self.nodes: dict[int, RsuNode] = {}
        self.rsu_states: dict[int, RsuState] = {}
        self.traces: dict[int, RsuTrace] = {}
        self.spies: dict[int, list[FaultyRsu]] = {}
        for site in self.layout.rsus:
            self.registry.register_rsu(
                site.rsu_id, site.lat, site.lon, site.coverage_m, site.rsu_id
            )
            entry = self.registry.rsu(site.rsu_id)
            assert entry is not None
            trace = RsuTrace(
                None if folder is None else folder / f"rsu{site.rsu_id}.jsonl",
                clock=lambda: settings.start_ms / 1000 + self.clock.seconds(),
            )
            rstate = RsuState(path(f"rsu{site.rsu_id}.sqlite"))
            link = InProcessLink(self.ingest, entry)
            fault = settings.faults.get(site.rsu_id)
            node: RsuNode
            if fault is None:
                node = RsuNode(site.rsu_id, cfg, rstate, link, trace, self.clock.seconds)
            else:
                node = FaultyRsu(
                    site.rsu_id,
                    cfg,
                    rstate,
                    link,
                    trace,
                    self.clock.seconds,
                    fault,
                    settings.seed * 1000 + site.rsu_id,
                )
                if fault.forward_from is not None:
                    self.spies.setdefault(fault.forward_from, []).append(node)
            self.nodes[site.rsu_id] = node
            self.rsu_states[site.rsu_id] = rstate
            self.traces[site.rsu_id] = trace

        self.fetcher = InProcessFetcher(self.nodes)
        self.query = LocationQuery(self.pcs, self.state, self.registry, self.hpke, self.fetcher)
        self.gen = np.random.default_rng(settings.seed)
        self.reports: list[Report] = []
        # Every envelope a vehicle submitted, by digest: (rsu_id, wire). Ground truth only
        self.submitted: dict[bytes, tuple[int, bytes]] = {}
        self.vehicles = place(
            self._new_client, self.layout, settings.vehicles, self.gen, settings.report_interval_s
        )
        self._radios = {v.vid: Radio(self, v) for v in self.vehicles}
        self._last_pcs_tick = 0.0

    def _new_client(self, i: int) -> Vehicle:
        vid = f"S{i:07d}".encode()
        key = SigningKey.generate()
        self.registry.register_vehicle(vid, key.public_bytes())
        return Vehicle(vid, key, self.hpke.public_bytes(), self.cfg, clock=self.clock.seconds)

    # --- Running ----------------------------------------------------------------------

    def pcs_tick(self) -> None:
        """What the PCS scheduler does each second (P2 §7.2, §7.3)."""
        self.pcs.build_all()
        self.pcs.consolidate()
        self.pcs.collect_garbage()
        self.ingest.check_gaps()

    def step(self, sending: bool = True) -> None:
        dt = self.settings.step_s
        self.clock.t += dt
        now, now_ms = self.clock.seconds(), self.clock.ms()
        for v in self.vehicles:
            report = v.step(now, now_ms, dt, self._radios[v.vid], sending)
            if report is not None:
                self.reports.append(report)
        for node in self.nodes.values():
            node.tick()
        if now - self._last_pcs_tick >= 1.0:
            self._last_pcs_tick = now
            self.pcs_tick()

    def run(self, seconds: float, sending: bool = True) -> None:
        end = self.clock.t + seconds
        while self.clock.t < end - 1e-9:
            self.step(sending)

    def settled(self) -> bool:
        """No vehicle waits for an ack and no RSU holds an envelope."""
        if any(v.client.unacked() for v in self.vehicles):
            return False
        return not any(s.held() for s in self.rsu_states.values())

    def drain(self, max_seconds: float) -> bool:
        """Keep driving with no new reports until settled, at most max_seconds."""
        end = self.clock.t + max_seconds
        while self.clock.t < end and not self.settled():
            self.step(sending=False)
        return self.settled()

    # --- Real data (P2 §13.1, CSV loader) -------------------------------------------------

    def replay(self, rows: Sequence[TraceRow], max_seconds: float = 3600.0) -> list[Report]:
        """Send each CSV row, at its own time, from its vehicle through the RSU it maps to.
        Rows must lie within [start_ms, start_ms + max_seconds)."""
        clients: dict[bytes, Vehicle] = {}
        radio = Radio(self)
        sent: list[Report] = []
        ordered = sorted(rows, key=lambda r: r.ts)
        i = 0
        end = self.clock.t + max_seconds
        while self.clock.t < end and (
            i < len(ordered) or any(c.unacked() for c in clients.values())
        ):
            self.clock.t += self.settings.step_s
            now_ms = self.clock.ms()
            while i < len(ordered) and ordered[i].ts <= now_ms:
                row = ordered[i]
                i += 1
                c = clients.get(row.vid)
                if c is None:
                    key = SigningKey.generate()
                    self.registry.register_vehicle(row.vid, key.public_bytes())
                    c = Vehicle(row.vid, key, self.hpke.public_bytes(), self.cfg,
                                clock=self.clock.seconds)  # fmt: skip
                    clients[row.vid] = c
                data = encode_position(row.lat, row.lon)
                p = c.record(row.ts, row.speed, data)
                c.send(p, row.rsu_id, radio)
                sent.append(Report(row.vid, p.seq, row.ts, row.speed, data, row.lat, row.lon,
                                   row.rsu_id))  # fmt: skip
            all_rsus = [s.rsu_id for s in self.layout.rsus]
            for c in clients.values():
                c.poll_acks(radio, all_rsus)
                c.resend_due(radio, all_rsus)
            for node in self.nodes.values():
                node.tick()
            self.pcs_tick()
        return sent

    # --- Reading the outcome -----------------------------------------------------------

    def ingested(self) -> dict[tuple[bytes, int], int]:
        """(vid, seq) -> forwarding rsu_id of every ACCEPTED record."""
        with self.state.reader() as db:
            rows = db.execute(
                "SELECT vid, seq, rsu_id FROM chain WHERE status = ?", (int(AckStatus.ACCEPTED),)
            ).fetchall()
        return {(bytes(r[0]), int(r[1])): int(r[2]) for r in rows}

    def close(self) -> None:
        self.query.close()
        self.pcs.close()
        for t in self.traces.values():
            t.close()
        for s in self.rsu_states.values():
            s.close()
        self.state.close()
