"""RSU behaviour, P2 §6 rules 1 to 6, without HTTP.

The RSU stores and forwards opaque, fixed-size envelopes and acks and never parses them: it
checks sizes, computes digests, and reads an ack's first 32 bytes, which name the envelope it
answers. This package must not import ``rangesse.envelope``, ``rangesse.crypto`` or any other
key-handling module (P2 §12; tests/test_rsu.py checks it).
"""

from __future__ import annotations

import math
import random
import threading
import time
from collections.abc import Callable, Sequence
from typing import Protocol

from rangesse.config import Config
from rangesse.rsu.state import DIGEST_LEN, Outstanding, RsuState, digest_of
from rangesse.rsu.trace import RsuTrace

W_ENV = 1232  # P2 §3; equal to rangesse.envelope.W_ENV, which tests check
ACK_LEN = 93  # P2 §5.2
FLUSH_ID_LEN = 16


class SizeRejected(ValueError):
    """A submission that is not exactly W_ENV bytes (rule 1)."""


class PcsLink(Protocol):
    """RSU to PCS (P2 §10 flush)."""

    def flush(self, rsu_id: int, flush_id: bytes, envelopes: Sequence[bytes]) -> list[bytes]:
        """Returns one ack per envelope the PCS could ack. Raises on any failure."""
        ...


class RsuNode:
    def __init__(
        self,
        rsu_id: int,
        cfg: Config,
        state: RsuState,
        link: PcsLink,
        trace: RsuTrace,
        clock: Callable[[], float] = time.time,
        rng: random.Random | None = None,
        fetch_rng: random.Random | None = None,
    ) -> None:
        """``rng`` draws flush_ids and shuffles flushes; ``fetch_rng`` shuffles fetch_unsent
        answers (default: ``rng``). Seeded sources are for test-mode runs only."""
        for source in (rng, fetch_rng):
            if (
                source is not None
                and not isinstance(source, random.SystemRandom)
                and not cfg.test_mode
            ):
                raise ValueError("a seeded RSU random source is refused outside test_mode")
        self.rsu_id = rsu_id
        self._cfg = cfg
        self._state = state
        self._link = link
        self._trace = trace
        self._clock = clock
        self._rng = random.SystemRandom() if rng is None else rng
        self._fetch_rng = self._rng if fetch_rng is None else fetch_rng
        self._tick_lock = threading.Lock()
        self._next_due = clock() + cfg.flush_interval_s

    # --- Rule 1: submit -------------------------------------------------------------

    def submit(self, body: bytes, session: str | None = None) -> bytes:
        """Store an envelope of exactly W_ENV bytes unless its digest is held; return the
        digest. Raises SizeRejected otherwise."""
        if len(body) != W_ENV:
            self.reject_size(len(body), session)
            raise SizeRejected("envelope must be W_env bytes")
        d = digest_of(body)
        new = self._state.add(d, body, self._clock())
        self._trace.write(
            "submit",
            status="stored" if new else "duplicate",
            session=session,
            digests=[d],
            size=len(body),
        )
        return d

    def reject_size(self, size: int, session: str | None = None) -> None:
        """Trace a submission refused for its size; nothing is stored."""
        self._trace.write("submit", status="rejected", session=session, size=size)

    # --- Rule 5: ack collection -----------------------------------------------------

    def get_ack(self, digest: bytes, session: str | None = None) -> bytes | None:
        """The 93-byte ack for a digest, or None ("not yet")."""
        if len(digest) != DIGEST_LEN:
            raise ValueError("digest must be 32 bytes")
        ack = self._state.ack(digest, self._clock())
        self._trace.write("ack_request", session=session, digests=[digest], found=ack is not None)
        return ack

    # --- Rule 6: fetch_unsent -------------------------------------------------------

    def fetch_unsent(self) -> list[bytes]:
        """Every held envelope, waiting or in an unacknowledged flush, in random order. The
        RSU may not filter or select."""
        held = self._state.held()
        self._fetch_rng.shuffle(held)
        self._trace.write(
            "fetch_unsent",
            status="ok",
            digests=[d for d, _ in held],
            count=len(held),
            size=sum(len(b) for _, b in held),
        )
        return [b for _, b in held]

    def fetch_refused(self) -> None:
        """A fetch_unsent without the PCS's token: traced, answered with nothing."""
        self._trace.write("fetch_unsent", status="unauthorized")

    # --- Rules 2 to 4: flushes ------------------------------------------------------

    def tick(self) -> None:
        """Called periodically: expire old acks, resend an overdue flush, or start one every
        T or at n_flush waiting envelopes. One flush at a time (SPEC-QUESTION 49)."""
        with self._tick_lock:
            now = self._clock()
            self._state.expire_acks(now)
            out = self._state.outstanding()
            if out is not None:
                if now - out.sent_at >= self._cfg.flush_timeout_s:
                    self._state.mark_resent(now)
                    self._send(out, out.attempts + 1)  # rule 4: same flush_id, same envelopes
                return
            due = now >= self._next_due
            if due:  # the next slot on the T grid after now, in one step (a clock jump or a
                # long pause must not loop once per missed slot)
                t = self._cfg.flush_interval_s
                self._next_due += (math.floor((now - self._next_due) / t) + 1) * t
            if due or self._state.waiting_count() >= self._cfg.n_flush:
                # A fresh random flush_id; SystemRandom.randbytes reads os.urandom
                flush_id = self._rng.randbytes(FLUSH_ID_LEN)
                started = self._state.start_flush(flush_id, now)
                if started is not None:
                    self._send(started, 1)

    def _send(self, out: Outstanding, attempt: int) -> None:
        envs = list(out.envelopes)
        self._rng.shuffle(envs)  # rule 2: random order
        self._trace.write(
            "flush_sent",
            digests=[d for d, _ in envs],
            flush_id=out.flush_id,
            attempt=attempt,
            count=len(envs),
            size=sum(len(b) for _, b in envs),
        )
        try:
            acks = self._link.flush(self.rsu_id, out.flush_id, [b for _, b in envs])
        except Exception:
            # SPEC-QUESTION: 57  the RSU sees that its flush failed; traced
            self._trace.write("flush_failed", flush_id=out.flush_id, attempt=attempt)
            return
        valid = [a for a in acks if len(a) == ACK_LEN]
        stored = self._state.complete_flush(
            out.flush_id, valid, self._clock() + self._cfg.ack_retention_s
        )
        self._trace.write(
            "flush_acked",
            digests=stored,
            flush_id=out.flush_id,
            attempt=attempt,
            count=len(envs),
            acks=len(acks),
        )

    def run(self, stop: threading.Event, interval_s: float = 0.25) -> None:
        """The flush loop, until ``stop`` is set."""
        while not stop.wait(interval_s):
            self.tick()
