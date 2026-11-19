"""Data Owner client: insert records and delete them by handle (SPEC Section 8, DO to PCS)."""

from __future__ import annotations

from collections.abc import Iterable
from types import TracebackType

from rangesse.clients._http import check, client
from rangesse.pcs.core import Record
from rangesse.storage.http import b64d, b64e


def _record_in(record: Record) -> dict[str, object]:
    return {
        "vid": b64e(record.vid),
        "ts": record.ts,
        "speed": record.speed,
        "data": b64e(record.data),
    }


class DOClient:
    def __init__(
        self, base_url: str, token: str, timeout: float = 120.0, verify: str | bool = True
    ) -> None:
        self._http = client(base_url, token, timeout, verify)

    def insert(self, vid: bytes, ts: int, speed: int, data: bytes = b"") -> bytes:
        """Returns the record's handle: keep it to delete the record."""
        response = self._http.post("/do/insert", json=_record_in(Record(vid, ts, speed, data)))
        check(response)
        return b64d(response.json()["handle"])

    def insert_many(self, records: Iterable[Record]) -> list[bytes]:
        """Returns the handles, in the same order."""
        response = self._http.post(
            "/do/insert_many", json={"records": [_record_in(r) for r in records]}
        )
        check(response)
        return [b64d(handle) for handle in response.json()["handles"]]

    def delete(self, handle: bytes) -> None:
        """Raises UnknownRecord or AlreadyDeleted."""
        check(self._http.post("/do/delete", json={"handle": b64e(handle)}))

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> DOClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
