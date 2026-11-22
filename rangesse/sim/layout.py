"""Road layout for the simulation (P2 §13.1): a grid of RSUs with roads between them.

RSUs stand at the intersections of a rows x cols grid, ``spacing_m`` apart (500 m by default)
with a coverage radius of ``coverage_m`` (300 m), so neighbouring coverage overlaps and every
point of every road is covered. Roads run along the grid lines; each segment joins two
neighbouring intersections and is typed ``urban`` or ``highway``: rows and columns listed in
``highway_rows`` and ``highway_cols`` are highways, all others urban.

Positions are metres east (x) and north (y) of the grid's south-west corner, mapped to latitude
and longitude by an equirectangular projection around ``origin``. All distances that decide
coverage use the haversine distance on those coordinates, as the PCS does (P2 §8).
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass, field

from rangesse.pcs.query import haversine_m

M_PER_DEG_LAT = 111_320.0
Node = tuple[int, int]  # (row, col)


@dataclass(frozen=True)
class RsuSite:
    rsu_id: int
    node: Node
    lat: float
    lon: float
    coverage_m: float


@dataclass(frozen=True)
class Segment:
    a: Node
    b: Node
    road: str  # "urban" or "highway"


@dataclass(frozen=True)
class Layout:
    rows: int
    cols: int
    spacing_m: float
    coverage_m: float
    origin: tuple[float, float]  # (lat, lon) of node (0, 0)
    rsus: tuple[RsuSite, ...]
    segments: tuple[Segment, ...]
    _neighbours: dict[Node, list[Node]] = field(default_factory=dict, repr=False)
    _roads: dict[frozenset[Node], str] = field(default_factory=dict, repr=False)

    def xy_of(self, node: Node) -> tuple[float, float]:
        return node[1] * self.spacing_m, node[0] * self.spacing_m

    def latlon(self, x: float, y: float) -> tuple[float, float]:
        lat0, lon0 = self.origin
        lat = lat0 + y / M_PER_DEG_LAT
        lon = lon0 + x / (M_PER_DEG_LAT * math.cos(math.radians(lat0)))
        return lat, lon

    def nodes(self) -> list[Node]:
        return sorted(self._neighbours)

    def neighbours(self, node: Node) -> list[Node]:
        return self._neighbours[node]

    def road(self, a: Node, b: Node) -> str:
        """The type of the segment between two neighbouring nodes."""
        return self._roads[frozenset((a, b))]

    def covering(self, lat: float, lon: float) -> list[RsuSite]:
        """RSUs whose coverage holds the point, nearest first (ties by rsu_id)."""
        found = [(haversine_m(lat, lon, r.lat, r.lon), r.rsu_id, r) for r in self.rsus]
        return [r for d, _, r in sorted(found) if d <= r.coverage_m]

    def nearest(self, lat: float, lon: float) -> RsuSite:
        """The nearest RSU, in coverage or not (the CSV loader's rule)."""
        return min(self.rsus, key=lambda r: (haversine_m(lat, lon, r.lat, r.lon), r.rsu_id))


def grid(
    rows: int,
    cols: int,
    spacing_m: float = 500.0,
    coverage_m: float = 300.0,
    origin: tuple[float, float] = (12.9716, 77.5946),
    highway_rows: Sequence[int] = (0,),
    highway_cols: Sequence[int] = (),
) -> Layout:
    """RSU ids are 1, 2, ... in row-major order; RSU i is in region i when registered."""
    if rows < 1 or cols < 1 or rows * cols < 2:
        raise ValueError("a grid needs at least two intersections")
    if spacing_m <= 0 or coverage_m <= 0:
        raise ValueError("spacing and coverage must be positive")
    if coverage_m < spacing_m / 2:
        raise ValueError("coverage must reach half the spacing, or roads have gaps")
    proto = Layout(rows, cols, spacing_m, coverage_m, origin, (), ())
    sites = []
    for r in range(rows):
        for c in range(cols):
            lat, lon = proto.latlon(*proto.xy_of((r, c)))
            sites.append(RsuSite(r * cols + c + 1, (r, c), lat, lon, coverage_m))
    hr, hc = set(highway_rows), set(highway_cols)
    segments: list[Segment] = []
    neighbours: dict[Node, list[Node]] = {(r, c): [] for r in range(rows) for c in range(cols)}
    for r in range(rows):
        for c in range(cols):
            if c + 1 < cols:
                segments.append(Segment((r, c), (r, c + 1), "highway" if r in hr else "urban"))
            if r + 1 < rows:
                segments.append(Segment((r, c), (r + 1, c), "highway" if c in hc else "urban"))
    for s in segments:
        neighbours[s.a].append(s.b)
        neighbours[s.b].append(s.a)
    roads = {frozenset((s.a, s.b)): s.road for s in segments}
    return Layout(
        rows, cols, spacing_m, coverage_m, origin, tuple(sites), tuple(segments), neighbours, roads
    )
