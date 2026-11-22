"""Faulty RSUs for the simulation (P2 §13.1).

An RSU may be set to:
- ``drop``: silently drop a fraction of submissions (it still answers with the digest);
- ``flush_delay_s``: hold each flush this much longer than the T / n_flush rule says;
- ``replay``: submit again, once each, envelopes it already flushed and had acknowledged;
- ``withhold``: leave a fraction of its held envelopes out of fetch_unsent (1.0: all);
- ``forward_from``: forward, as its own, envelopes it overhears being submitted to another RSU.

The PCS should recover from each (resends, duplicates, later flushes) or raise an alarm within G
(RSU_MISMATCH at once, GAP_TIMEOUT for what is lost); §13.2 test 12 checks that. Withheld
envelopes are missed by that query without notice and ingested later (SPEC-QUESTION 50).
"""

from __future__ import annotations

import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from rangesse.config import Config
from rangesse.rsu.node import PcsLink, RsuNode
from rangesse.rsu.state import Outstanding, RsuState, digest_of
from rangesse.rsu.trace import RsuTrace


@dataclass(frozen=True)
class Fault:
    drop: float = 0.0
    flush_delay_s: float = 0.0
    replay: bool = False
    withhold: float = 0.0
    forward_from: int | None = None

    def __post_init__(self) -> None:
        if not (0.0 <= self.drop <= 1.0 and 0.0 <= self.withhold <= 1.0):
            raise ValueError("drop and withhold are fractions")
        if self.flush_delay_s < 0:
            raise ValueError("flush_delay_s must be non-negative")


class FaultyRsu(RsuNode):
    def __init__(
        self,
        rsu_id: int,
        cfg: Config,
        state: RsuState,
        link: PcsLink,
        trace: RsuTrace,
        clock: Callable[[], float],
        fault: Fault,
        seed: int,
    ) -> None:
        super().__init__(rsu_id, cfg, state, link, trace, clock)
        self.fault = fault
        self._fault_rng = random.Random(seed)  # noqa: S311 - simulation only
        self._held_since: float | None = None
        self._flushed: list[bytes] = []  # bodies of acknowledged flushes, for replay
        self._replayed: set[bytes] = set()
        self.dropped = 0

    def submit(self, body: bytes, session: str | None = None) -> bytes:
        if self.fault.drop and len(body) == 1232 and self._fault_rng.random() < self.fault.drop:
            self.dropped += 1
            d = digest_of(body)
            self._trace.write("submit", status="stored", session=session, digests=[d], size=1232)
            return d  # answers as if it stored it
        return super().submit(body, session)

    def overhear(self, body: bytes) -> None:
        """An envelope submitted to the RSU this one forwards from (forward_from)."""
        self._state.add(digest_of(body), body, self._clock())

    def fetch_unsent(self) -> list[bytes]:
        held = super().fetch_unsent()
        if self.fault.withhold <= 0:
            return held
        return [e for e in held if self._fault_rng.random() >= self.fault.withhold]

    def tick(self) -> None:
        now = self._clock()
        if self.fault.replay:
            for body in self._flushed:
                d = digest_of(body)
                if d not in self._replayed:
                    self._replayed.add(d)
                    self._state.add(d, body, now)
                    break  # one replay per tick
        if self.fault.flush_delay_s > 0 and self._state.outstanding() is None:
            due = now >= self._next_due or self._state.waiting_count() >= self._cfg.n_flush
            if due and self._state.waiting_count():
                if self._held_since is None:
                    self._held_since = now
                if now - self._held_since < self.fault.flush_delay_s:
                    self._state.expire_acks(now)
                    return
                self._held_since = None
                self._next_due = min(self._next_due, now)
        super().tick()

    def _send(self, out: Outstanding, attempt: int) -> None:
        bodies: Sequence[bytes] = [b for _, b in out.envelopes]
        super()._send(out, attempt)
        if self._state.outstanding() is None and self.fault.replay:  # acknowledged
            self._flushed.extend(b for b in bodies if digest_of(b) not in self._replayed)
