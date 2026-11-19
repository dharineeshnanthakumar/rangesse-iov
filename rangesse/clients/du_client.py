"""Data User client: range queries on speed (SPEC Section 8, DU to PCS). Holds no keys."""

from __future__ import annotations

from types import TracebackType

from rangesse.clients._http import check, client
from rangesse.pcs.core import Record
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
