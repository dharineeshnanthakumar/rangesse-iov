"""Append-only trace of everything the CS receives or sends: the adversary's view (SPEC Section 8).

One JSON object per line, always with the same keys. Byte strings are hex. ``time`` is the
receipt time in float seconds, so it cannot be confused with a record ts in integer
milliseconds. Ciphertext is recorded by size; every identifier (index_id, token, rid, label)
is recorded in full, in the order sent or received.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from rangesse.storage.api import DictName, Pair, PayloadItem, StorageAPI

# SPEC-QUESTION: 19  `name` is added to the field list of Section 8
# SPEC-QUESTION: 20  `labels` holds what the CS sees beyond the upload row of Section 10
TRACE_FIELDS = ("time", "call", "index_id", "name", "token", "rids", "labels", "missing", "sizes")
SIZE_FIELDS = ("req_count", "req_bytes", "resp_count", "resp_bytes", "missing_count")


def _hex_list(items: Sequence[bytes] | None) -> list[str] | None:
    return None if items is None else [item.hex() for item in items]


class TraceWriter:
    def __init__(self, path: str | Path, clock: Callable[[], float] = time.time) -> None:
        self._file = open(path, "a", encoding="utf-8")  # noqa: SIM115 - closed by close()
        self.clock = clock
        self._lock = threading.Lock()

    def log(
        self,
        call: str,
        at: float,
        *,
        index_id: bytes | None = None,
        name: str | None = None,
        token: bytes | None = None,
        rids: Sequence[bytes] | None = None,
        labels: Sequence[bytes] | None = None,
        missing: Sequence[bytes] | None = None,
        req_count: int = 0,
        req_bytes: int = 0,
        resp_count: int = 0,
        resp_bytes: int = 0,
    ) -> None:
        record = {
            "time": at,
            "call": call,
            "index_id": None if index_id is None else index_id.hex(),
            "name": name,
            "token": None if token is None else token.hex(),
            "rids": _hex_list(rids),
            "labels": _hex_list(labels),
            "missing": _hex_list(missing),
            "sizes": {
                "req_count": req_count,
                "req_bytes": req_bytes,
                "resp_count": resp_count,
                "resp_bytes": resp_bytes,
                "missing_count": 0 if missing is None else len(missing),
            },
        }
        line = json.dumps(record, separators=(",", ":"))
        with self._lock:
            self._file.write(line + "\n")
            self._file.flush()

    def close(self) -> None:
        with self._lock:
            self._file.close()


class TracedStorage:
    """Wraps any StorageAPI backend and logs each call, with its response, to the trace."""

    def __init__(self, inner: StorageAPI, trace: TraceWriter) -> None:
        self._inner = inner
        self._trace = trace

    def put_payloads(self, items: Sequence[PayloadItem]) -> None:
        at = self._trace.clock()
        self._inner.put_payloads(items)
        self._trace.log(
            "put_payloads",
            at,
            rids=[rid for rid, _ in items],
            req_count=len(items),
            req_bytes=sum(len(rid) + len(ct) for rid, ct in items),
        )

    def get_payloads(self, rids: Sequence[bytes]) -> list[tuple[bytes, bytes | None]]:
        at = self._trace.clock()
        found = self._inner.get_payloads(rids)
        present = [ct for _, ct in found if ct is not None]
        self._trace.log(
            "get_payloads",
            at,
            rids=rids,
            missing=[rid for rid, ct in found if ct is None],
            req_count=len(rids),
            req_bytes=sum(len(rid) for rid in rids),
            resp_count=len(present),
            resp_bytes=sum(len(ct) for ct in present),
        )
        return found

    def delete_payloads(self, rids: Sequence[bytes]) -> None:
        at = self._trace.clock()
        self._inner.delete_payloads(rids)
        self._trace.log(
            "delete_payloads",
            at,
            rids=rids,
            req_count=len(rids),
            req_bytes=sum(len(rid) for rid in rids),
        )

    def put_dict(self, index_id: bytes, name: DictName, entries: Sequence[Pair]) -> None:
        at = self._trace.clock()
        self._inner.put_dict(index_id, name, entries)
        self._trace.log(
            "put_dict",
            at,
            index_id=index_id,
            name=name,
            labels=[lbl for lbl, _ in entries],
            req_count=len(entries),
            req_bytes=sum(len(lbl) + len(value) for lbl, value in entries),
        )

    def search(self, index_id: bytes, name: DictName, token: bytes) -> list[bytes]:
        at = self._trace.clock()
        values = self._inner.search(index_id, name, token)
        self._trace.log(
            "search",
            at,
            index_id=index_id,
            name=name,
            token=token,
            req_count=1,
            req_bytes=len(token),
            resp_count=len(values),
            resp_bytes=sum(len(value) for value in values),
        )
        return values

    def dump_dict(self, index_id: bytes, name: DictName) -> list[Pair]:
        at = self._trace.clock()
        pairs = self._inner.dump_dict(index_id, name)
        self._trace.log(
            "dump_dict",
            at,
            index_id=index_id,
            name=name,
            labels=[lbl for lbl, _ in pairs],
            resp_count=len(pairs),
            resp_bytes=sum(len(lbl) + len(value) for lbl, value in pairs),
        )
        return pairs

    def delete_index(self, index_id: bytes) -> None:
        at = self._trace.clock()
        self._inner.delete_index(index_id)
        self._trace.log("delete_index", at, index_id=index_id)


def read_trace(path: str | Path) -> list[dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh]
