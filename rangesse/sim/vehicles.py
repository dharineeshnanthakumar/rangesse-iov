"""Moving vehicles (P2 §13.1): random drives along the road grid, speeds from the Phase 1
generator's mixture for each segment's road type, a report every ``report_interval_s`` sent to
the nearest RSU in coverage (so a vehicle hands over as it moves), ack polling, and resends.

Each vehicle has a radio session per RSU visit: a random id drawn when the vehicle enters an
RSU's coverage and dropped when it leaves (SPEC-QUESTION 51). It is never derived from the vid.
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from dataclasses import dataclass, field

import numpy as np

from rangesse.datagen.speeds import segment_speed
from rangesse.sim.layout import Layout, Node
from rangesse.vehicle.client import Pending, Transport, Vehicle

MIN_MOVE_KMH = 3.0  # a jammed vehicle still creeps along, so it hands over eventually


@dataclass(frozen=True)
class Report:
    """What a vehicle reported, for the simulation's ground truth."""

    vid: bytes
    seq: int
    ts: int
    speed: int
    data: bytes
    lat: float
    lon: float
    rsu_id: int  # the RSU the first copy went to
    road: str = ""  # the road type the vehicle was on: "urban" or "highway"


def encode_position(lat: float, lon: float) -> bytes:
    """A report's data: its position, two big-endian doubles."""
    return struct.pack(">dd", lat, lon)


@dataclass
class SimVehicle:
    client: Vehicle
    layout: Layout
    gen: np.random.Generator
    report_interval_s: float
    at: Node
    to: Node
    progress_m: float = 0.0
    speed: int = 0
    next_report: float = 0.0
    sessions: dict[int, str] = field(default_factory=dict)  # rsu_id -> radio session id

    def __post_init__(self) -> None:
        self.speed = segment_speed(self.gen, self.layout.road(self.at, self.to))

    @property
    def vid(self) -> bytes:
        return self.client.vid

    def position(self) -> tuple[float, float]:
        ax, ay = self.layout.xy_of(self.at)
        bx, by = self.layout.xy_of(self.to)
        f = self.progress_m / self.layout.spacing_m
        return self.layout.latlon(ax + (bx - ax) * f, ay + (by - ay) * f)

    def move(self, dt: float) -> None:
        self.progress_m += max(float(self.speed), MIN_MOVE_KMH) / 3.6 * dt
        while self.progress_m >= self.layout.spacing_m:
            self.progress_m -= self.layout.spacing_m
            options = [n for n in self.layout.neighbours(self.to) if n != self.at]
            if not options:
                options = self.layout.neighbours(self.to)
            nxt = options[int(self.gen.integers(len(options)))]
            self.at, self.to = self.to, nxt
            self.speed = segment_speed(self.gen, self.layout.road(self.at, self.to))

    def in_range(self) -> list[int]:
        """RSUs covering the vehicle, nearest first; keeps one session per RSU visit."""
        lat, lon = self.position()
        here = [r.rsu_id for r in self.layout.covering(lat, lon)]
        for rsu_id in list(self.sessions):
            if rsu_id not in here:
                del self.sessions[rsu_id]  # left the coverage: the visit is over
        for rsu_id in here:
            if rsu_id not in self.sessions:
                self.sessions[rsu_id] = self.gen.bytes(8).hex()
        return here

    def step(
        self, now: float, now_ms: int, dt: float, radio: Transport, sending: bool = True
    ) -> Report | None:
        """Move, report if due, collect acks, resend. Returns the new report, if any."""
        self.move(dt)
        here = self.in_range()
        report = None
        if sending and now >= self.next_report and here:
            self.next_report = now + self.report_interval_s
            lat, lon = self.position()
            data = encode_position(lat, lon)
            p: Pending = self.client.record(now_ms, self.speed, data)
            self.client.send(p, here[0], radio)
            road = self.layout.road(self.at, self.to)
            report = Report(self.vid, p.seq, now_ms, self.speed, data, lat, lon, here[0], road)
        self.client.poll_acks(radio, here)
        self.client.resend_due(radio, here)
        return report


def place(
    make_client: Callable[[int], Vehicle],
    layout: Layout,
    n: int,
    gen: np.random.Generator,
    report_interval_s: float,
) -> list[SimVehicle]:
    """n vehicles at random intersections, each heading to a random neighbour, with their
    first reports spread over one interval."""
    nodes = layout.nodes()
    out = []
    for i in range(n):
        at = nodes[int(gen.integers(len(nodes)))]
        nbrs = layout.neighbours(at)
        to = nbrs[int(gen.integers(len(nbrs)))]
        v = SimVehicle(make_client(i), layout, gen, report_interval_s, at, to)
        v.next_report = float(gen.uniform(0, report_interval_s))
        out.append(v)
    return out
