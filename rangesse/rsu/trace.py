"""The RSU's trace: everything it receives or sends, one JSON line per event (P2 §6, §11).

This is the RSU's adversary view. Envelopes and acks appear only by digest and size, the way
the cloud trace shows labels and rids; the RSU cannot read either. Fields:

    time      RSU clock, float seconds
    event     submit | ack_request | flush_sent | flush_acked | flush_failed | fetch_unsent
    status    submit: stored | duplicate | rejected; fetch_unsent: ok | unauthorized
    session   the radio session that made a vehicle-side call (simulation only), else null
    digests   hex digests of the envelopes or acks involved
    flush_id  hex, for flush events
    attempt   1 for the first sending of a flush, then 2, 3, ...
    count     number of envelopes sent, returned or stored
    acks      number of acks received with a flush answer
    found     ack_request: whether an ack was there
    bytes     bytes received (submit) or sent (fetch_unsent, flush_sent)
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

# SPEC-QUESTION: 66  flush_failed is not in P2 §6's event list
EVENTS = ("submit", "ack_request", "flush_sent", "flush_acked", "flush_failed", "fetch_unsent")
TRACE_FIELDS = (
    "time",
    "event",
    "status",
    "session",
    "digests",
    "flush_id",
    "attempt",
    "count",
    "acks",
    "found",
    "bytes",
)


class RsuTrace:
    """Append-only JSON lines; None as path keeps the trace in memory only (``records``)."""

    def __init__(self, path: str | Path | None, clock: Callable[[], float] = time.time) -> None:
        self._lock = threading.Lock()
        self._fh = None if path is None else open(path, "a", encoding="utf-8")  # noqa: SIM115
        self._clock = clock
        self.records: list[dict[str, Any]] = []

    def write(
        self,
        event: str,
        *,
        status: str | None = None,
        session: str | None = None,
        digests: Sequence[bytes] = (),
        flush_id: bytes | None = None,
        attempt: int | None = None,
        count: int | None = None,
        acks: int | None = None,
        found: bool | None = None,
        size: int | None = None,
    ) -> None:
        if event not in EVENTS:
            raise ValueError(f"unknown RSU trace event {event}")
        record: dict[str, Any] = {
            "time": self._clock(),
            "event": event,
            "status": status,
            "session": session,
            "digests": [d.hex() for d in digests],
            "flush_id": None if flush_id is None else flush_id.hex(),
            "attempt": attempt,
            "count": count,
            "acks": acks,
            "found": found,
            "bytes": size,
        }
        line = json.dumps(record, separators=(",", ":"))
        with self._lock:
            self.records.append(record)
            if self._fh is not None:
                self._fh.write(line + "\n")
                self._fh.flush()

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None


def read_trace(path: str | Path) -> list[dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]
