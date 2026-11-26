"""A6: RSU traffic analysis (A §6), from one RSU's own view (and, for A6c only, two
neighbouring RSUs' views pooled, a collusion experiment labelled as such).

A6a, speed from dwell time. A vehicle submits to the nearest RSU in coverage, so an RSU receives
submissions only along its serving zone: on each road out of it, up to halfway to the nearest
neighbouring RSU along that road (capped at its coverage radius). A visit enters on one road and
leaves on another, which the RSU does not know, so the zone length is the mean over pairs of
its roads (SPEC-QUESTION 90).

- ``main``: speed = zone length / (last submission - first submission + one report interval),
  where each submission stands for one interval of travel. The vehicle keeps polling for acks
  until its copies are acknowledged or it leaves the full coverage, so ack requests show it was
  in coverage at least from the first to the last event of the session: the vehicle covered at
  most half the zone plus the coverage radius in that time, which caps the estimate.
- ``naive``: speed = 2 x coverage radius / (last submission - first submission + one interval).

The report interval is not granted: the RSU infers it from its own trace, as the median gap
between consecutive submissions of one session.

A6b, query timing: every fetch_unsent call tells the RSU when a query whose window reached the
present covered its area. The attack lists the times.

A6c, linking across RSUs (COLLUSION EXPERIMENT): two RSUs pool their views and link each session
ending at one to a session starting at the other within a handover window, preferring the
candidate whose submissions keep the same rhythm (time modulo the report interval), then the
smallest gap.
"""

from __future__ import annotations

import math
import statistics
from collections.abc import Sequence
from dataclasses import dataclass

from rangesse.attacks.prior import A6Prior
from rangesse.attacks.views import RsuView

EARTH_M = 6_371_000.0
COLLUSION_LABEL = "collusion experiment: two RSUs' views pooled (A §6, A6c)"


def _metres(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_M * math.asin(math.sqrt(a))


def _bearing(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Initial bearing from point 1 to point 2, degrees."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dl = math.radians(lon2 - lon1)
    y = math.sin(dl) * math.cos(p2)
    x = math.cos(p1) * math.sin(p2) - math.sin(p1) * math.cos(p2) * math.cos(dl)
    return (math.degrees(math.atan2(y, x)) + 360.0) % 360.0


def road_zones(prior: A6Prior) -> list[float]:
    """For each road out of the RSU, the length of its serving zone along that road: halfway to
    the nearest neighbouring RSU in that road's direction, at most the coverage radius."""
    zones = []
    for (a_lat, a_lon), (b_lat, b_lon) in prior.roads:
        # The road's far end, seen from the RSU
        if _metres(prior.lat, prior.lon, a_lat, a_lon) < _metres(
            prior.lat, prior.lon, b_lat, b_lon
        ):
            far = (b_lat, b_lon)
        else:
            far = (a_lat, a_lon)
        heading = _bearing(prior.lat, prior.lon, *far)
        zone = prior.coverage_m
        for _, n_lat, n_lon in prior.neighbours:
            off = abs((_bearing(prior.lat, prior.lon, n_lat, n_lon) - heading + 180) % 360 - 180)
            if off <= 10.0:  # a neighbour along this road
                zone = min(zone, _metres(prior.lat, prior.lon, n_lat, n_lon) / 2)
        zones.append(zone)
    return zones


def zone_length(prior: A6Prior) -> float:
    """The serving zone's length for a visit through the RSU: the mean, over pairs of distinct
    roads, of the two roads' zones (a single road: in and out along it)."""
    zones = road_zones(prior)
    if not zones:
        return 2 * prior.coverage_m
    if len(zones) == 1:
        return 2 * zones[0]
    pairs = [zones[i] + zones[j] for i in range(len(zones)) for j in range(i + 1, len(zones))]
    return sum(pairs) / len(pairs)


@dataclass(frozen=True)
class Session:
    session: str
    submits: tuple[float, ...]  # submission times, sorted
    events: tuple[float, ...]  # every event of the session (submissions and ack requests)
    digests: tuple[str, ...]  # the envelopes it submitted (for scoring only)


def sessions_of(view: RsuView) -> list[Session]:
    submits: dict[str, list[float]] = {}
    events: dict[str, list[float]] = {}
    digests: dict[str, list[str]] = {}
    for e in view.events:
        if e.session is None:
            continue
        events.setdefault(e.session, []).append(e.time)
        if e.event == "submit" and e.status in ("stored", "duplicate"):
            submits.setdefault(e.session, []).append(e.time)
            digests.setdefault(e.session, []).extend(e.digests)
    return [
        Session(s, tuple(sorted(t)), tuple(sorted(events[s])), tuple(digests.get(s, ())))
        for s, t in submits.items()
    ]


def report_interval(sessions: Sequence[Session]) -> float:
    """The median gap between consecutive submissions of one session."""
    gaps = [
        b - a for s in sessions for a, b in zip(s.submits, s.submits[1:], strict=False) if b > a
    ]
    return statistics.median(gaps) if gaps else math.nan


@dataclass(frozen=True)
class VisitEstimate:
    session: str
    submissions: int
    dwell_s: float  # last - first submission + one interval
    presence_s: float  # first to last event, ack requests included
    main_kmh: float
    naive_kmh: float
    digests: tuple[str, ...]  # the envelopes submitted in the session (part of the view)


@dataclass
class A6aResult:
    prior: A6Prior
    interval_s: float
    zone_m: float
    visits: list[VisitEstimate]


def run_a6a(view: RsuView, prior: A6Prior) -> A6aResult:
    sessions = sessions_of(view)
    interval = report_interval(sessions)
    zone = zone_length(prior)
    out = []
    for s in sessions:
        if not s.submits or math.isnan(interval):
            continue
        dwell = s.submits[-1] - s.submits[0] + interval
        presence = s.events[-1] - s.events[0]
        main = zone / dwell
        if presence > dwell:  # in coverage longer than the submissions show
            main = min(main, (zone / 2 + prior.coverage_m) / presence)
        naive = 2 * prior.coverage_m / dwell
        out.append(
            VisitEstimate(
                s.session, len(s.submits), dwell, presence, main * 3.6, naive * 3.6, s.digests
            )
        )
    return A6aResult(prior, interval, zone, out)


def run_a6b(view: RsuView) -> list[float]:
    """When the RSU learnt that a query covered it: every authorised fetch_unsent."""
    return [e.time for e in view.events if e.event == "fetch_unsent" and e.status == "ok"]


@dataclass(frozen=True)
class Link:
    ending: str  # session at the first RSU
    starting: str | None  # its guessed continuation at the second RSU, or None
    candidates: int  # sessions starting at the second RSU within the handover window


@dataclass
class A6cResult:
    label: str
    rsus: tuple[int, int]
    interval_s: float
    window_s: float
    links: list[Link]


def _link_score(t: Session, end: float, interval: float) -> tuple[float, float]:
    """Rhythm first (the phase of its first submission against the ending session's last),
    then the handover gap."""
    d = abs((t.submits[0] % interval) - (end % interval))
    return (min(d, interval - d), t.submits[0] - end)


def run_a6c(a: RsuView, b: RsuView, window_intervals: float = 3.0) -> A6cResult:
    """COLLUSION EXPERIMENT. Link sessions ending at ``a`` to sessions starting at ``b``."""
    sa, sb = sessions_of(a), sessions_of(b)
    interval = report_interval([*sa, *sb])
    window = window_intervals * interval
    links = []
    for s in sa:
        end = s.submits[-1]
        cands = [t for t in sb if end < t.submits[0] <= end + window]
        best = None
        if cands:
            best = min(cands, key=lambda t: _link_score(t, end, interval)).session
        links.append(Link(s.session, best, len(cands)))
    return A6cResult(COLLUSION_LABEL, (a.rsu_id, b.rsu_id), interval, window, links)
