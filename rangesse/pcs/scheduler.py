"""Closes a batch every Delta seconds and triggers consolidation (SPEC 7.3, 7.5).

A full buffer (B_max) closes its batch at once, in the insert itself (PCS.insert_many). Each
tick also runs cleanup, so deletions held back by a slow query do not wait for the next build.
"""

from __future__ import annotations

import logging
import threading

from rangesse.pcs.core import PCS

log = logging.getLogger(__name__)


class Scheduler:
    def __init__(self, pcs: PCS, interval_s: float) -> None:
        if interval_s <= 0:
            raise ValueError("interval_s must be positive")
        self._pcs = pcs
        self._interval = interval_s
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.ticks = 0
        self.errors = 0
        self.last_error: str | None = None  # exception type only: never data (Section 11)

    def tick(self) -> None:
        """One round: close the batch, merge while any level holds s, clean up."""
        self._pcs.build_batch()
        self._pcs.consolidate()
        self._pcs.collect_garbage()
        self.ticks += 1

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            try:
                self.tick()
            except Exception as exc:  # keep running: the next tick retries
                self.errors += 1
                self.last_error = type(exc).__name__
                log.warning("scheduler tick failed: %s", self.last_error)

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("already started")
        self._thread = threading.Thread(target=self._run, name="rangesse-scheduler", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 30.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)

    def stats(self) -> dict[str, object]:
        return {
            "interval_s": self._interval,
            "ticks": self.ticks,
            "errors": self.errors,
            "last_error": self.last_error,
        }
