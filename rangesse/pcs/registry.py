"""Vehicle registry, RSU registry and region map (P2 §4).

Both live in the PCS database. region_id is always read from the RSU registry, never
derived from rsu_id, although in Phase 2 every RSU is registered with region_id = rsu_id.
"""

from __future__ import annotations

import math
import sqlite3
import time
from collections.abc import Callable
from enum import Enum
from typing import NamedTuple

from rangesse import crypto
from rangesse.envelope import VID_LEN
from rangesse.pcs.state import PCSState

_UINT32_MAX = 0xFFFFFFFF


class RsuTokens(NamedTuple):
    """What register_rsu hands out, once (P2 §10): the RSU's flush token, which the PCS keeps
    only as a hash, and the PCS's fetch token for that RSU, which the PCS keeps in its fetch
    token file and the RSU only as a hash (SPEC-QUESTION 67)."""

    flush: str
    fetch: str


class VehicleStatus(Enum):
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"


class VehicleEntry(NamedTuple):
    vid: bytes
    public_key: bytes  # raw Ed25519, 32 bytes
    status: VehicleStatus
    registered_at_ms: int


class RsuEntry(NamedTuple):
    rsu_id: int
    lat: float
    lon: float
    coverage_m: float
    region_id: int
    url: str | None = None  # where the PCS reaches it for fetch_unsent (SPEC-QUESTION 62)


def _now_ms() -> int:
    return int(time.time() * 1000)


def _check_uint32(name: str, value: int) -> None:
    if not 0 <= value <= _UINT32_MAX:
        raise ValueError(f"{name} must be a uint32")


class Registry:
    def __init__(self, state: PCSState, clock_ms: Callable[[], int] = _now_ms) -> None:
        self._state = state
        self._clock_ms = clock_ms

    # --- Vehicles -------------------------------------------------------------------

    def register_vehicle(self, vid: bytes, public_key: bytes) -> VehicleEntry:
        """Raises KeyError if the vid was ever registered (a revoked vid stays revoked)."""
        if len(vid) != VID_LEN:
            raise ValueError("vid must be 8 bytes")
        crypto.check_ed25519_public_key(public_key)
        entry = VehicleEntry(vid, public_key, VehicleStatus.ACTIVE, self._clock_ms())
        try:
            with self._state.transaction() as db:
                db.execute(
                    "INSERT INTO vehicles (vid, public_key, status, registered_at) "
                    "VALUES (?, ?, ?, ?)",
                    (vid, public_key, entry.status.value, entry.registered_at_ms),
                )
        except sqlite3.IntegrityError as exc:
            raise KeyError(vid.hex()) from exc
        return entry

    def revoke_vehicle(self, vid: bytes) -> bool:
        """Every later envelope from this vid is rejected. Its ingested records are kept.
        False if the vid is unknown."""
        with self._state.transaction() as db:
            cur = db.execute(
                "UPDATE vehicles SET status = ? WHERE vid = ?", (VehicleStatus.REVOKED.value, vid)
            )
            return cur.rowcount > 0

    def vehicle(self, vid: bytes) -> VehicleEntry | None:
        with self._state.reader() as db:
            row = db.execute(
                "SELECT vid, public_key, status, registered_at FROM vehicles WHERE vid = ?",
                (vid,),
            ).fetchone()
        if row is None:
            return None
        return VehicleEntry(row[0], row[1], VehicleStatus(row[2]), row[3])

    def active_key(self, vid: bytes) -> bytes | None:
        """The public key of an ACTIVE vehicle; None if unknown or revoked (7.2 step 2)."""
        entry = self.vehicle(vid)
        if entry is None or entry.status is not VehicleStatus.ACTIVE:
            return None
        return entry.public_key

    # --- RSUs and regions -----------------------------------------------------------

    def register_rsu(
        self,
        rsu_id: int,
        lat: float,
        lon: float,
        coverage_m: float,
        region_id: int,
        url: str | None = None,
    ) -> RsuTokens:
        """Returns the RSU's flush token (the PCS keeps only its hash) and a new fetch token
        for it, which the caller stores (SPEC-QUESTION 67). Raises KeyError if the rsu_id is
        taken. ``url`` is the RSU's base address for fetch_unsent; an RSU
        without one cannot be read (SPEC-QUESTION 62)."""
        if url is not None and not url.startswith(("http://", "https://")):
            raise ValueError("url must be an http or https address")
        _check_uint32("rsu_id", rsu_id)
        _check_uint32("region_id", region_id)
        if not (math.isfinite(lat) and -90.0 <= lat <= 90.0):
            raise ValueError("lat must be in [-90, 90]")
        if not (math.isfinite(lon) and -180.0 <= lon <= 180.0):
            raise ValueError("lon must be in [-180, 180]")
        if not (math.isfinite(coverage_m) and coverage_m > 0):
            raise ValueError("coverage radius must be positive")
        token = crypto.new_token()
        try:
            with self._state.transaction() as db:
                db.execute(
                    "INSERT INTO rsus (rsu_id, lat, lon, coverage_m, region_id, token_hash, url) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (rsu_id, lat, lon, coverage_m, region_id, crypto.hash_token(token), url),
                )
        except sqlite3.IntegrityError as exc:
            raise KeyError(rsu_id) from exc
        return RsuTokens(token, crypto.new_token())

    def rsu(self, rsu_id: int) -> RsuEntry | None:
        with self._state.reader() as db:
            row = db.execute(
                "SELECT rsu_id, lat, lon, coverage_m, region_id, url FROM rsus WHERE rsu_id = ?",
                (rsu_id,),
            ).fetchone()
        return None if row is None else RsuEntry(*row)

    def rsus(self) -> list[RsuEntry]:
        with self._state.reader() as db:
            rows = db.execute(
                "SELECT rsu_id, lat, lon, coverage_m, region_id, url FROM rsus ORDER BY rsu_id"
            ).fetchall()
        return [RsuEntry(*r) for r in rows]

    def rsu_for_token(self, token: str) -> RsuEntry | None:
        """The RSU holding this bearer token (7.1 step 1), if any."""
        with self._state.reader() as db:
            row = db.execute(
                "SELECT rsu_id, lat, lon, coverage_m, region_id, url FROM rsus "
                "WHERE token_hash = ?",
                (crypto.hash_token(token),),
            ).fetchone()
        return None if row is None else RsuEntry(*row)

    def region_of(self, rsu_id: int) -> int:
        """The region an RSU belongs to. Raises KeyError for an unregistered RSU."""
        entry = self.rsu(rsu_id)
        if entry is None:
            raise KeyError(rsu_id)
        return entry.region_id
