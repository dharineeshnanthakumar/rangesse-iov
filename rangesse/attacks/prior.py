"""The prior knowledge each attack is granted (A §2), as explicit objects.

An attack receives its adversary view and one of these objects, and nothing else: no query
ranges, vehicle ids, seeds, region locations or config values, except a field listed here.
Every field is written to the attack's output metadata (``to_metadata``).
``tests/test_attacks_separation.py`` checks that each class holds only the fields
docs/ATTACKS.md allows for its attack.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import Any, ClassVar


@dataclass(frozen=True)
class Prior:
    attack: ClassVar[str] = ""

    def to_metadata(self) -> dict[str, Any]:
        """Every field granted, for the output metadata."""
        return {"attack": self.attack, "granted": dataclasses.asdict(self)}


@dataclass(frozen=True)
class A1Prior(Prior):
    """A1 (A §3) needs no prior knowledge beyond its view, whose public parameters are the
    scheme's (Kerckhoffs)."""

    attack: ClassVar[str] = "A1"


@dataclass(frozen=True)
class A2Prior(Prior):
    """A2 (A §4): a public speed distribution, as a quantile table, and the general shape of
    the query workload (A §2)."""

    attack: ClassVar[str] = "A2"
    speed_quantiles: tuple[float, ...]  # the prior's quantile at (j + 0.5) / len, j = 0, 1, ...
    prior_source: str  # where the distribution came from, in words (matched or mismatched)
    workload_shape: str  # e.g. "threshold queries for speeding are common"
    # The workload's general shape as numbers (SPEC-QUESTION 86): for each speed value v, the
    # expected share of queries whose range contains v, from the workload's definition
    workload_touch_profile: tuple[float, ...]


@dataclass(frozen=True)
class A3Prior(Prior):
    """A3 (A §5, SPEC-QUESTION 70, 71): that a target vehicle was in an area during a window,
    for how long, and (worst case) which indexes hold that area's records for the window; the
    public scheme parameters and report interval; the A2 prior."""

    attack: ClassVar[str] = "A3"
    area: str  # an opaque name for the RSU region the target was seen in
    window_start_s: float
    window_end_s: float
    presence_s: float  # how long the target was in the area during the window
    report_interval_s: float  # public: how often a vehicle reports
    n_min: int  # public scheme parameters
    k_min: int
    speeding_kmh: int  # the posted limit of the road V was seen on (SPEC-QUESTION 91)
    road_speeding_rate: float  # public: the share of records over that road type's limit
    # public (SPEC-QUESTION 95): P(a visit speeds | its m bin) for V's road type, fitted on the
    # calibration simulation; bins publicdata.M_BINS
    speeding_by_m: tuple[float, ...]
    # worst case only: every index that held the area's records for W at any time up to the
    # decision, including ones later consolidated (SPEC-QUESTION 97)
    index_ids: tuple[str, ...] | None
    speed_quantiles: tuple[float, ...]
    workload_shape: str
    workload_touch_profile: tuple[float, ...]
    workload_thresholds: tuple[int, ...]  # the workload's "speed >= x" queries, ascending


@dataclass(frozen=True)
class A6Prior(Prior):
    """A6 (A §6, SPEC-QUESTION 72): an RSU's own position and coverage, the roads around it,
    and its neighbouring RSUs' positions."""

    attack: ClassVar[str] = "A6"
    rsu_id: int
    lat: float
    lon: float
    coverage_m: float
    roads: tuple[tuple[tuple[float, float], tuple[float, float]], ...]  # (lat, lon) segment ends
    neighbours: tuple[tuple[int, float, float], ...]  # (rsu_id, lat, lon) of nearby RSUs
