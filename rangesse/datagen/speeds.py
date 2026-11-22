"""Synthetic vehicle speeds (spec section 12, "Data"), and a CSV loader for real traces.

The generator draws each record's speed from a mixture of three road types:

- **urban**: normal, mean ``urban_mean`` (40 km/h), standard deviation ``urban_sd`` (12);
- **highway**: one of the speed limits in ``limits`` (80, 100, 120 km/h), chosen uniformly; the
  speed is normal with mean ``limit - highway_below`` (3 km/h below the limit, where traffic
  bunches) and standard deviation ``highway_sd`` (7), so the histogram peaks just under each limit;
- **congestion**: the absolute value of a normal with standard deviation ``congestion_sd`` (6),
  so speeds pile up near 0.

``weights`` (0.45, 0.35, 0.20) are the base shares of the three types.

``skew`` in [0, 1) concentrates the data. Each weight is raised to the power ``1 + 4 * skew``
and renormalised, so the most common road type takes a larger share, and every standard
deviation is multiplied by ``1 - 0.7 * skew``, so the peaks get narrower. ``skew = 0`` is the
base mixture; ``skew = 0.9`` puts about 75% of records on urban roads, in sharp peaks.

Speeds are rounded and clamped to [0, m). Timestamps (Unix ms) are uniform over
[``start_ms``, ``start_ms + span_ms``) and sorted, so records arrive in time order. Vehicle ids
are 8 bytes, ``V`` and seven digits, drawn from ``vehicles`` distinct vehicles.

Every dataset records its seed: pass ``seed`` to reproduce a run; without one, a seed is drawn
from the OS CSPRNG and stored in ``Dataset.seed``. The seed covers the data only; keys, handles
and storage rids always come from the CSPRNG.
"""

from __future__ import annotations

import csv
import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np
import numpy.typing as npt

from rangesse.pcs.core import Record

VID_LEN = 8


@dataclass(frozen=True)
class Dataset:
    speeds: npt.NDArray[np.int64]
    ts: npt.NDArray[np.int64]
    vids: list[bytes]
    seed: int | None  # None for data loaded from a file
    params: dict[str, Any] = field(default_factory=dict)

    def __len__(self) -> int:
        return len(self.speeds)

    def records(self, start: int = 0, stop: int | None = None) -> list[Record]:
        """Records in [start, stop). Each record's data is its index (4 bytes), so a result
        can be matched back to the dataset."""
        stop = len(self) if stop is None else stop
        return [
            Record(self.vids[i], int(self.ts[i]), int(self.speeds[i]), i.to_bytes(4, "big"))
            for i in range(start, stop)
        ]

    def meta(self) -> dict[str, Any]:
        return {"seed": self.seed, "n": len(self), **self.params}


def generate(
    n: int,
    seed: int | None = None,
    skew: float = 0.0,
    *,
    m: int = 256,
    weights: Sequence[float] = (0.45, 0.35, 0.20),
    limits: Sequence[int] = (80, 100, 120),
    urban_mean: float = 40.0,
    urban_sd: float = 12.0,
    highway_below: float = 3.0,
    highway_sd: float = 7.0,
    congestion_sd: float = 6.0,
    start_ms: int = 1_700_000_000_000,
    span_ms: int = 3_600_000,
    vehicles: int = 500,
) -> Dataset:
    if n < 0:
        raise ValueError("n must be non-negative")
    if not 0.0 <= skew < 1.0:
        raise ValueError("skew must be in [0, 1)")
    if len(weights) != 3 or min(weights) < 0 or sum(weights) <= 0:
        raise ValueError("weights: three non-negative shares for urban, highway, congestion")
    if not limits or vehicles < 1 or span_ms < 1:
        raise ValueError("need at least one limit, one vehicle and a positive span")
    seed = secrets.randbits(32) if seed is None else seed
    gen = np.random.default_rng(seed)

    tilted = np.asarray(weights, dtype=float) ** (1.0 + 4.0 * skew)
    shares = tilted / tilted.sum()
    spread = 1.0 - 0.7 * skew
    road = gen.choice(3, size=n, p=shares)

    speed = np.empty(n)
    urban = road == 0
    speed[urban] = gen.normal(urban_mean, urban_sd * spread, urban.sum())
    highway = road == 1
    limit = gen.choice(np.asarray(limits, dtype=float), size=highway.sum())
    speed[highway] = gen.normal(limit - highway_below, highway_sd * spread)
    jam = road == 2
    speed[jam] = np.abs(gen.normal(0.0, congestion_sd * spread, jam.sum()))
    speeds = np.clip(np.rint(speed), 0, m - 1).astype(np.int64)

    ts = np.sort(gen.integers(start_ms, start_ms + span_ms, size=n, dtype=np.int64))
    vid_numbers = gen.integers(1, vehicles + 1, size=n)
    vids = [f"V{v:07d}".encode() for v in vid_numbers]
    params = {
        "generator": "mixture",
        "skew": skew,
        "m": m,
        "weights": list(weights),
        "effective_shares": [round(float(x), 4) for x in shares],
        "limits": list(limits),
        "urban_mean": urban_mean,
        "urban_sd": urban_sd,
        "highway_below": highway_below,
        "highway_sd": highway_sd,
        "congestion_sd": congestion_sd,
        "start_ms": start_ms,
        "span_ms": span_ms,
        "vehicles": vehicles,
    }
    return Dataset(speeds, ts, vids, seed, params)


def load_csv(path: str | Path, m: int = 256) -> Dataset:
    """A real trace with columns vid, ts (Unix ms) and speed (km/h), header row required.

    vid is text of at most 8 ASCII characters (padded with zero bytes). Speeds are rounded and
    clamped to [0, m), as the PCS would. Rows are sorted by ts.
    """
    rows: list[tuple[bytes, int, int]] = []
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        missing = {"vid", "ts", "speed"} - set(reader.fieldnames or ())
        if missing:
            raise ValueError(f"CSV is missing columns: {sorted(missing)}")
        for line, row in enumerate(reader, start=2):
            vid = row["vid"].strip().encode("ascii")
            if not vid or len(vid) > VID_LEN:
                raise ValueError(f"line {line}: vid must be 1 to {VID_LEN} ASCII characters")
            speed = max(0, min(m - 1, round(float(row["speed"]))))
            rows.append((vid.ljust(VID_LEN, b"\x00"), int(row["ts"]), speed))
    rows.sort(key=lambda r: r[1])
    return Dataset(
        np.asarray([r[2] for r in rows], dtype=np.int64),
        np.asarray([r[1] for r in rows], dtype=np.int64),
        [r[0] for r in rows],
        None,
        {"generator": "csv", "source": str(path), "m": m},
    )


def segment_speed(
    gen: np.random.Generator,
    road: str,
    *,
    m: int = 256,
    weights: Sequence[float] = (0.45, 0.35, 0.20),
    limits: Sequence[int] = (80, 100, 120),
    urban_mean: float = 40.0,
    urban_sd: float = 12.0,
    highway_below: float = 3.0,
    highway_sd: float = 7.0,
    congestion_sd: float = 6.0,
) -> int:
    """One speed for a vehicle on a road segment of type ``road`` (P2 §13.1), from the same
    mixture as ``generate``: an urban segment is urban traffic or congestion, a highway segment
    highway traffic or congestion, in the proportions of ``weights``."""
    if road == "urban":
        own = weights[0]
    elif road == "highway":
        own = weights[1]
    else:
        raise ValueError("road must be urban or highway")
    jam = gen.random() < weights[2] / (own + weights[2])
    if jam:
        speed = abs(gen.normal(0.0, congestion_sd))
    elif road == "urban":
        speed = gen.normal(urban_mean, urban_sd)
    else:
        speed = gen.normal(float(gen.choice(np.asarray(limits))) - highway_below, highway_sd)
    return int(np.clip(np.rint(speed), 0, m - 1))
