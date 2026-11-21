"""Runs the batching rule, consolidation and cleanup periodically (SPEC 7.3, 7.5; P2 §7.3).

Each tick applies the per-region batching rule of P2 §7.3, which itself waits for Delta, so the
PCS server ticks every second (P2 §7.3: "every second the scheduler checks each region"). A full
Phase 1 buffer (B_max) closes its batch at once, in the insert itself. Each tick also runs
cleanup, so deletions held back by a slow query do not wait for the next build, and any extra
periodic task, such as the gap-timeout check of P2 §7.2.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Sequence

from rangesse.pcs.core import PCS

log = logging.getLogger(__name__)


class Scheduler:
    def __init__(
        self, pcs: PCS, interval_s: float, extra: Sequence[Callable[[], object]] = ()
    ) -> None:
        if interval_s <= 0:
            raise ValueError("interval_s must be positive")
        self._pcs = pcs
        self._extra = list(extra)
        self._interval = interval_s
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.ticks = 0
        self.errors = 0
        self.last_error: str | None = None  # exception type only: never data (Section 11)

    def tick(self) -> None:
        """One round: build every region the batching rule allows, merge while any region's
        level holds s, clean up, then the extra tasks."""
        self._pcs.build_all()
        self._pcs.consolidate()
        self._pcs.collect_garbage()
        for task in self._extra:
            task()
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
