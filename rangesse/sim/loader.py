"""CSV loader for real trajectories (P2 §13.1): columns vid, ts, lat, lon, speed.

Each row is mapped to the RSU nearest its position (by haversine distance, as the PCS selects
RSUs), whether or not the row lies in that RSU's coverage. vid is 1 to 8 ASCII characters,
padded with zero bytes; ts is Unix ms; speed is km/h, rounded and clamped to [0, m) as the PCS
would. Rows come back sorted by ts.
"""

from __future__ import annotations

import csv
import math
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from rangesse.sim.layout import Layout

VID_LEN = 8
COLUMNS = ("vid", "ts", "lat", "lon", "speed")


@dataclass(frozen=True)
class TraceRow:
    vid: bytes
    ts: int
    lat: float
    lon: float
    speed: int
    rsu_id: int


def load(path: str | Path, layout: Layout, m: int = 256) -> list[TraceRow]:
    rows: list[TraceRow] = []
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        missing = set(COLUMNS) - set(reader.fieldnames or ())
        if missing:
            raise ValueError(f"CSV is missing columns: {sorted(missing)}")
        for line, row in enumerate(reader, start=2):
            vid = row["vid"].strip().encode("ascii")
            if not vid or len(vid) > VID_LEN:
                raise ValueError(f"line {line}: vid must be 1 to {VID_LEN} ASCII characters")
            lat, lon = float(row["lat"]), float(row["lon"])
            if not (math.isfinite(lat) and -90 <= lat <= 90 and math.isfinite(lon)):
                raise ValueError(f"line {line}: bad position")
            if not -180 <= lon <= 180:
                raise ValueError(f"line {line}: bad position")
            speed = max(0, min(m - 1, round(float(row["speed"]))))
            rsu = layout.nearest(lat, lon).rsu_id
            rows.append(TraceRow(vid.ljust(VID_LEN, b"\x00"), int(row["ts"]), lat, lon, speed, rsu))
    rows.sort(key=lambda r: r.ts)
    return rows
