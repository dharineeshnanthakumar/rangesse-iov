"""Data User client: range queries on speed (SPEC Section 8, DU to PCS). Holds no keys."""

from __future__ import annotations

from collections.abc import Sequence
from types import TracebackType
from typing import Any

from rangesse.clients._http import check, client
from rangesse.pcs.core import Record
from rangesse.pcs.query import QueryError, QueryResult
from rangesse.storage.http import b64d


class DUClient:
    def __init__(
        self, base_url: str, token: str, timeout: float = 120.0, verify: str | bool = True
    ) -> None:
        self._http = client(base_url, token, timeout, verify)

    def query(self, lo: int, hi: int, t1: int | None = None, t2: int | None = None) -> list[Record]:
        """Live records with lo <= speed <= hi and t1 <= ts <= t2.

        Raises PermissionError (not, or no longer, authorised), IntegrityError or
        SnapshotExpired.
        """
        response = self._http.post("/du/query", json={"lo": lo, "hi": hi, "t1": t1, "t2": t2})
        check(response)
        return [
            Record(b64d(r["vid"]), r["ts"], r["speed"], b64d(r["data"]))
            for r in response.json()["records"]
        ]

    def query_location(
        self,
        lo: int,
        hi: int,
        lat: float,
        lon: float,
        r: float,
        t1: int | None = None,
        t2: int | None = None,
        fields: Sequence[str] | None = None,
    ) -> QueryResult:
        """P2 §8: rows near (lat, lon) within r metres. Raises QueryError for bad input,
        PermissionError, IntegrityError or SnapshotExpired."""
        body: dict[str, Any] = {"lo": lo, "hi": hi, "t1": t1, "t2": t2}
        body.update({"lat": lat, "lon": lon, "r": r, "fields": fields})
        response = self._http.post("/du/query", json=body)
        if response.status_code == 400:
            raise QueryError(str(response.json().get("detail", "")))
        check(response)
        data = response.json()
        rows = [
            {k: (b64d(v) if k in ("vid", "data") else v) for k, v in row.items()}
            for row in data["rows"]
        ]
        return QueryResult(rows, list(data["incomplete_rsus"]), int(data["as_of"]))

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> DUClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
