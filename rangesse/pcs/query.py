"""Location-scoped queries (P2 §8) on top of the Phase 1 query core.

Steps, as amended by SPEC-QUESTION 42 to 44:
  1. validate; 2. select RSUs S by haversine distance and their regions R;
  3. if the window reaches the present, read every RSU in S with fetch_unsent, in parallel,
     each within fetch_timeout, and check each envelope as 7.2 steps 1 to 4 plus the RECORD
     content check, changing no state;
  4. snapshot the manifest, the buffers of R, the chain table and the directory;
  5./6. P1 query core on R's indexes, R's buffers and the unsent RECORDs;
  7. combine: drop unsent copies already processed (#43), delete-wins, unsent DELETEs, dedup;
  8. fetch, decrypt, fill rsu_id, project.

The PCS calls fetch_unsent exactly when step 3 says, on every RSU in S, whatever any buffer
holds (P2 §12). Nothing here writes PCS state.
"""

from __future__ import annotations

import base64
import math
from collections.abc import Collection, Sequence
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from rangesse import envelope
from rangesse.crypto import HpkePrivateKey, IntegrityError
from rangesse.envelope import AuthFailed, EnvType, OpenFailed
from rangesse.pcs.core import PCS, SnapshotExpired
from rangesse.pcs.fetch_tokens import FetchTokens
from rangesse.pcs.registry import Registry, RsuEntry
from rangesse.pcs.state import PCSState, Snapshot

EARTH_RADIUS_M = 6_371_008.8  # mean Earth radius (IUGG)
FIELDS = ("vid", "ts", "speed", "rsu_id", "data")


def haversine_m(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in metres."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_RADIUS_M * math.asin(min(1.0, math.sqrt(a)))


class QueryError(ValueError):
    """An invalid location query (P2 §8 step 1)."""


class Unreachable(Exception):
    """An RSU in S has no address in the registry, so it cannot be read (SPEC-QUESTION 62).
    The service answers 501, as for location queries that are not configured."""


class RsuFetcher(Protocol):
    """PCS to RSU fetch_unsent (P2 §10)."""

    def reachable(self, rsu: RsuEntry) -> bool:
        """Whether this RSU can be read at all."""
        ...

    def fetch_unsent(self, rsu_id: int) -> list[bytes]:
        """Every envelope the RSU holds. Raises on any failure."""
        ...


class HttpRsuFetcher:
    """fetch_unsent over HTTP, at the address the RSU registry holds for each RSU
    (SPEC-QUESTION 62), with that RSU's own fetch token (SPEC-QUESTION 67)."""

    def __init__(
        self,
        registry: Registry,
        tokens: FetchTokens,
        timeout_s: float = 2.0,
        verify: str | bool = True,
    ) -> None:
        self._registry = registry
        self._tokens = tokens
        self._client = httpx.Client(timeout=timeout_s, verify=verify)

    def reachable(self, rsu: RsuEntry) -> bool:
        return rsu.url is not None and self._tokens.get(rsu.rsu_id) is not None

    def fetch_unsent(self, rsu_id: int) -> list[bytes]:
        entry = self._registry.rsu(rsu_id)
        token = self._tokens.get(rsu_id)
        if entry is None or entry.url is None or token is None:
            raise Unreachable(f"RSU {rsu_id} has no address or no fetch token")
        r = self._client.post(
            f"{entry.url.rstrip('/')}/fetch_unsent", headers={"Authorization": f"Bearer {token}"}
        )
        r.raise_for_status()
        return [base64.b64decode(e) for e in r.json()["envelopes"]]

    def close(self) -> None:
        self._client.close()


@dataclass(frozen=True)
class QueryResult:
    rows: list[dict[str, Any]]
    incomplete_rsus: list[int]
    as_of: int  # PCS time of the snapshot, Unix ms


@dataclass(frozen=True)
class _UnsentRecord:
    vid: bytes
    seq: int
    ts: int
    speed: int  # clamped
    data: bytes
    rsu_id: int  # the RSU it was read from
    digest: bytes


@dataclass(frozen=True)
class _UnsentDelete:
    vid: bytes
    seq: int
    handle: bytes


class LocationQuery:
    def __init__(
        self,
        pcs: PCS,
        state: PCSState,
        registry: Registry,
        hpke_key: HpkePrivateKey,
        fetcher: RsuFetcher,
        workers: int = 16,
    ) -> None:
        self._pcs = pcs
        self._state = state
        self._registry = registry
        self._key = hpke_key
        self._fetcher = fetcher
        self._cfg = pcs.config
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="fetch-unsent")

    def close(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)

    # --- Steps 1 and 2 ----------------------------------------------------------------

    def _validate(
        self, lo: int, hi: int, lat: float, lon: float, r: float, fields: Sequence[str]
    ) -> None:
        if not 0 <= lo <= hi < self._cfg.m:
            raise QueryError("range must satisfy 0 <= lo <= hi < m")
        if not (math.isfinite(lat) and -90 <= lat <= 90 and math.isfinite(lon)):
            raise QueryError("bad point")
        if not -180 <= lon <= 180:
            raise QueryError("bad point")
        if not (math.isfinite(r) and 0 < r <= self._cfg.r_max_m):
            raise QueryError("radius must satisfy 0 < r <= r_max")
        unknown = set(fields) - set(FIELDS)
        if unknown:
            raise QueryError(f"unknown fields: {sorted(unknown)}")

    def select(self, lat: float, lon: float, r: float) -> list[RsuEntry]:
        """S: every RSU whose distance to the point is at most r plus its coverage."""
        return [
            e
            for e in self._registry.rsus()
            if haversine_m(lat, lon, e.lat, e.lon) <= r + e.coverage_m
        ]

    # --- Step 3 -----------------------------------------------------------------------

    def _reaches_present(self, t2: int | None, now_ms: int) -> bool:
        return t2 is None or t2 >= now_ms - int(self._cfg.fresh_window * 1000)

    def _fetch_all(self, rsu_ids: Sequence[int]) -> tuple[dict[int, list[bytes]], list[int]]:
        """fetch_unsent on every RSU in parallel; an RSU that fails or does not answer within
        fetch_timeout is incomplete. Never waits longer than fetch_timeout in all."""
        futures: dict[int, Future[list[bytes]]] = {
            rid: self._pool.submit(self._fetcher.fetch_unsent, rid) for rid in rsu_ids
        }
        wait(futures.values(), timeout=self._cfg.fetch_timeout_s)  # all in parallel
        got: dict[int, list[bytes]] = {}
        incomplete: list[int] = []
        for rid, fut in futures.items():
            if fut.done() and fut.exception() is None:
                got[rid] = fut.result()
            else:
                incomplete.append(rid)
        return got, sorted(incomplete)

    def _inspect(
        self, wire: bytes, rsu_id: int, now_ms: int
    ) -> _UnsentRecord | _UnsentDelete | None:
        """7.2 steps 1 to 4 and the RECORD content check, changing no state."""
        try:
            opened = envelope.open_envelope(wire, self._key, self._registry.active_key)
        except (OpenFailed, AuthFailed):
            return None
        b = opened.body
        if envelope.format_error(b) is not None:
            return None
        if b.type == EnvType.RECORD and b.data_len > self._cfg.max_data_len:
            return None
        if b.rsu_id != rsu_id:  # the origin check uses the RSU being read
            return None
        if b.type == EnvType.DELETE:
            return _UnsentDelete(b.vid, b.seq, b.payload)
        if not now_ms - self._cfg.t_late_ms <= b.ts <= now_ms + self._cfg.t_skew_ms:
            return None
        speed = max(0, min(self._cfg.m - 1, b.speed))
        return _UnsentRecord(b.vid, b.seq, b.ts, speed, b.payload, rsu_id, opened.digest)

    # --- The query --------------------------------------------------------------------

    def query(
        self,
        lo: int,
        hi: int,
        t1: int | None,
        t2: int | None,
        lat: float,
        lon: float,
        r: float,
        fields: Sequence[str] | None = None,
    ) -> QueryResult:
        """Raises QueryError, Unreachable, IntegrityError or SnapshotExpired."""
        wanted = tuple(FIELDS if fields is None else fields)
        self._validate(lo, hi, lat, lon, r, wanted)
        now_ms = self._pcs.now_ms()
        s = self.select(lat, lon, r)  # step 2
        if not s:
            return QueryResult([], [], now_ms)  # and nothing is sent anywhere
        # SPEC-QUESTION: 62, 67  an RSU in S without an address or fetch token makes the query
        # unanswerable, whatever the window: the RSUs read never depend on more than S and t2
        missing = [e.rsu_id for e in s if not self._fetcher.reachable(e)]
        if missing:
            raise Unreachable(f"RSUs without an address or fetch token: {missing}")
        regions = sorted({e.region_id for e in s})  # from the registry, never from rsu_id

        # Step 3, before the snapshot (SPEC-QUESTION 42)
        records: list[_UnsentRecord] = []
        deletes: list[_UnsentDelete] = []
        incomplete: list[int] = []
        if self._reaches_present(t2, now_ms):
            got, incomplete = self._fetch_all([e.rsu_id for e in s])
            for rsu_id, wires in got.items():
                for wire in wires:
                    c = self._inspect(wire, rsu_id, now_ms)
                    if isinstance(c, _UnsentRecord):
                        records.append(c)
                    elif isinstance(c, _UnsentDelete):
                        deletes.append(c)

        # Step 4
        keys = {(c.vid, c.seq) for c in records} | {(d.vid, d.seq) for d in deletes}
        snap = self._pcs.snapshot(
            lo, hi, t1, t2, regions=regions, chain_keys=keys, handles={d.handle for d in deletes}
        )
        as_of = self._pcs.now_ms()
        try:
            try:
                rows = self._answer(snap, lo, hi, t1, t2, regions, records, deletes, wanted)
            except IntegrityError as exc:
                if self._pcs.expired(snap):
                    raise SnapshotExpired("query ran past snapshot_timeout_s") from exc
                raise
            if self._pcs.expired(snap):
                raise SnapshotExpired("query ran past snapshot_timeout_s")
        finally:
            self._pcs.release_snapshot(snap)
        return QueryResult(rows, incomplete, as_of)

    def _answer(
        self,
        snap: Snapshot,
        lo: int,
        hi: int,
        t1: int | None,
        t2: int | None,
        regions: Collection[int],
        records: Sequence[_UnsentRecord],
        deletes: Sequence[_UnsentDelete],
        wanted: Sequence[str],
    ) -> list[dict[str, Any]]:
        # 7.1: an unsent copy already processed is dropped; its outcome is in the snapshot
        done = snap.chain_present
        records = [c for c in records if (c.vid, c.seq) not in done]
        deletes = [d for d in deletes if (d.vid, d.seq) not in done]
        # 7.3: an unsent DELETE of a handle owned by the same vid removes that record
        extra_dels = {
            snap.handle_owners[d.handle][0]
            for d in deletes
            if d.handle in snap.handle_owners and snap.handle_owners[d.handle][1] == d.vid
        }
        # Steps 5 and 6, and 7.2 (delete-wins), on R's indexes and buffers
        live = self._pcs.live(snap, lo, hi, t1, t2, regions=regions, extra_dels=extra_dels)
        # Step 6 for the unsent RECORDs; the filters apply to RECORDs only (#44)
        records = [
            c
            for c in records
            if lo <= c.speed <= hi and (t1 is None or c.ts >= t1) and (t2 is None or c.ts <= t2)
        ]
        # 7.4: one row per (vid, seq), a copy with a rid over an unsent one; among unsent
        # copies, the one read from the lowest rsu_id (then digest), so the result is stable
        # SPEC-QUESTION: 63
        have = {(p.vid, p.seq) for _, p in live}
        unsent: dict[tuple[bytes, int], _UnsentRecord] = {}
        for c in sorted(records, key=lambda c: (c.rsu_id, c.digest)):
            key = (c.vid, c.seq)
            if key not in have:
                unsent.setdefault(key, c)

        # Step 8: rsu_id from the directory, or the RSU an unsent record was read from
        rsu_of = self._state.rsu_ids([(p.vid, p.seq) for _, p in live])
        full: list[dict[str, Any]] = [
            {
                "vid": p.vid,
                "ts": p.ts,
                "speed": p.a,
                "rsu_id": rsu_of.get((p.vid, p.seq)),
                "data": p.data,
                "_key": (p.ts, p.vid, p.seq),
            }
            for _, p in live
        ]
        full += [
            {
                "vid": c.vid,
                "ts": c.ts,
                "speed": c.speed,
                "rsu_id": c.rsu_id,
                "data": c.data,
                "_key": (c.ts, c.vid, c.seq),
            }
            for c in unsent.values()
        ]
        full.sort(key=lambda row: row["_key"])
        return [{f: row[f] for f in wanted} for row in full]
