"""A vehicle: seq and hash-chain state, sealing, resends and ack collection (P2 §5).

Each envelope gets the next seq (RECORD and DELETE alike) and the record_hash of the previous
one as prev_hash. A copy is one sealing of an envelope for one RSU, with a fresh k_ack. A
resend seals the same content again (same type, seq, ts, speed, data and prev_hash) with a
new rsu_id and a new k_ack, so the chain is unchanged.

An ack that does not open under the copy's k_ack (a dummy ack for a refused envelope, or
an altered one) counts as no ack. After max_resends resends with no ack, the vehicle stops
and reports the envelope as undelivered (SPEC-QUESTION 57); its seq stays used, so the PCS
sees a gap.

The radio link is a ``Transport``; the vehicle only reaches RSUs in coverage, which the
caller passes in. Vehicle state is in memory.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Protocol

from rangesse import envelope
from rangesse.config import Config
from rangesse.crypto import SYSTEM_RNG, Rng, SigningKey
from rangesse.envelope import (
    HANDLE_LEN,
    K_ACK_LEN,
    VID_LEN,
    ZERO_HASH,
    AckError,
    AckPlain,
    AckStatus,
    EnvelopeBody,
    EnvType,
)


class Transport(Protocol):
    """Vehicle to RSU (P2 §10). Neither call is authenticated."""

    def submit(self, rsu_id: int, wire: bytes) -> bytes:
        """Returns the digest the RSU computed."""
        ...

    def get_ack(self, rsu_id: int, digest: bytes) -> bytes | None:
        """The 93-byte ack, or None for "not yet"."""
        ...


@dataclass(frozen=True)
class Copy:
    """One sealing of an envelope, sent to one RSU."""

    rsu_id: int
    wire: bytes
    digest: bytes
    k_ack: bytes
    sent_at: float  # vehicle clock, seconds


@dataclass
class Pending:
    """An envelope the vehicle has created, until an ack for any of its copies arrives."""

    env_type: EnvType
    seq: int
    ts: int
    speed: int
    data: bytes
    prev_hash: bytes
    record_hash: bytes
    copies: list[Copy] = field(default_factory=list)
    ack: AckPlain | None = None

    @property
    def done(self) -> bool:
        return self.ack is not None


def _now() -> float:
    return time.monotonic()


class Vehicle:
    def __init__(
        self,
        vid: bytes,
        signing_key: SigningKey,
        pcs_public_key: bytes,
        cfg: Config,
        rng: Rng | None = None,
        clock: Callable[[], float] = _now,
    ) -> None:
        if len(vid) != VID_LEN:
            raise ValueError("vid must be 8 bytes")
        self.vid = vid
        self._key = signing_key
        self._pcs_public_key = pcs_public_key
        self._cfg = cfg
        # k_ack must come from the CSPRNG (P2 §12); a seeded Rng is a test-mode build only
        self._rng = SYSTEM_RNG if rng is None else rng
        self._clock = clock
        self._next_seq = 1
        self._last_hash = ZERO_HASH
        self._pending: dict[int, Pending] = {}  # seq -> envelope, until acked or given up
        self.results: dict[int, AckPlain] = {}  # seq -> ack, once one arrived
        self.undelivered: dict[int, Pending] = {}  # seq -> envelope given up on

    @property
    def public_key(self) -> bytes:
        """The vehicle's Ed25519 public key, as registered with the PCS."""
        return self._key.public_bytes()

    @property
    def next_seq(self) -> int:
        return self._next_seq

    # --- Creating envelopes ---------------------------------------------------------

    def record(self, ts: int, speed: int, data: bytes) -> Pending:
        """A new RECORD; it takes the next seq and extends the chain."""
        return self._new(EnvType.RECORD, ts, speed, data)

    def delete(self, handle: bytes, ts: int) -> Pending:
        """A DELETE of one of this vehicle's handles; ts is the request time."""
        if len(handle) != HANDLE_LEN:
            raise ValueError("handle must be 16 bytes")
        return self._new(EnvType.DELETE, ts, 0, handle)

    def _new(self, env_type: EnvType, ts: int, speed: int, data: bytes) -> Pending:
        # Validate now: a body that cannot be encoded must not consume a seq
        body = self._body(env_type, self._next_seq, 0, ts, speed, self._last_hash, data, None)
        body.encode()
        pending = Pending(
            env_type,
            body.seq,
            ts,
            speed,
            data,
            body.prev_hash,
            envelope.record_hash(body),
        )
        self._pending[pending.seq] = pending
        self._next_seq += 1
        self._last_hash = pending.record_hash
        return pending

    def _body(
        self,
        env_type: EnvType,
        seq: int,
        rsu_id: int,
        ts: int,
        speed: int,
        prev_hash: bytes,
        data: bytes,
        k_ack: bytes | None,
    ) -> EnvelopeBody:
        k = bytes(K_ACK_LEN) if k_ack is None else k_ack
        return envelope.make_body(env_type, self.vid, seq, rsu_id, ts, speed, prev_hash, k, data)

    # --- Copies ---------------------------------------------------------------------

    def seal_copy(self, pending: Pending, rsu_id: int) -> Copy:
        """Seal the envelope for one RSU, with a fresh k_ack (P2 §12)."""
        k_ack = self._rng.randbytes(K_ACK_LEN)
        body = self._body(
            pending.env_type,
            pending.seq,
            rsu_id,
            pending.ts,
            pending.speed,
            pending.prev_hash,
            pending.data,
            k_ack,
        )
        wire = envelope.seal(envelope.sign(body, self._key), self._pcs_public_key)
        copy = Copy(rsu_id, wire, envelope.digest(wire), k_ack, self._clock())
        pending.copies.append(copy)
        return copy

    def send(self, pending: Pending, rsu_id: int, transport: Transport) -> Copy:
        copy = self.seal_copy(pending, rsu_id)
        transport.submit(rsu_id, copy.wire)
        return copy

    # --- Acks -----------------------------------------------------------------------

    def accept_ack(self, pending: Pending, copy: Copy, wire: bytes) -> AckPlain:
        """Read an ack with the k_ack of the copy it answers. Raises AckError if it does not
        decrypt, or names another vehicle or seq."""
        ack = envelope.open_ack(copy.k_ack, copy.digest, wire)
        if ack.vid != self.vid or ack.seq != pending.seq:
            raise AckError("ack is for another envelope")
        if pending.ack is None:
            pending.ack = ack
            self.results[pending.seq] = ack
            self._pending.pop(pending.seq, None)
        return ack

    def poll_acks(self, transport: Transport, reachable: Sequence[int]) -> list[AckPlain]:
        """Ask each reachable RSU for the acks of the copies sent to it."""
        reach = set(reachable)
        got: list[AckPlain] = []
        for pending in list(self._pending.values()):
            for copy in pending.copies:
                if copy.rsu_id not in reach or pending.done:
                    continue
                wire = transport.get_ack(copy.rsu_id, copy.digest)
                if wire is None:
                    continue
                try:
                    got.append(self.accept_ack(pending, copy, wire))
                except AckError:
                    continue  # not ours, or altered: keep waiting, the resend timer still runs
        return got

    # --- Resends --------------------------------------------------------------------

    def unacked(self) -> list[Pending]:
        return sorted(self._pending.values(), key=lambda p: p.seq)

    def _give_up(self, t: float) -> None:
        """Envelopes whose last allowed copy has gone unacked for A become undelivered."""
        for pending in self.unacked():
            if (
                len(pending.copies) > self._cfg.max_resends
                and t - pending.copies[-1].sent_at >= self._cfg.resend_after_s
            ):
                del self._pending[pending.seq]
                self.undelivered[pending.seq] = pending

    def due_for_resend(self, now: float | None = None) -> list[Pending]:
        """Envelopes with no ack within A of their latest copy (and those never sent), that
        have resends left. Gives up on the others first."""
        t = self._clock() if now is None else now
        self._give_up(t)
        due = []
        for pending in self.unacked():
            if not pending.copies or t - pending.copies[-1].sent_at >= self._cfg.resend_after_s:
                due.append(pending)
        return due

    def resend_due(self, transport: Transport, reachable: Sequence[int]) -> list[Copy]:
        """Send each due envelope through a reachable RSU other than the one its latest copy
        went to (P2 §5.1 "Resending"); ``reachable`` is in order of preference. An envelope
        with no other RSU in reach waits."""
        sent = []
        for pending in self.due_for_resend():
            last = pending.copies[-1].rsu_id if pending.copies else None
            target = next((r for r in reachable if r != last), None)
            if target is not None:
                sent.append(self.send(pending, target, transport))
        return sent

    def handle_of(self, seq: int) -> bytes | None:
        """The handle the PCS gave a RECORD, once it is acked ACCEPTED or DUPLICATE."""
        ack = self.results.get(seq)
        if ack is None or ack.status not in (AckStatus.ACCEPTED, AckStatus.DUPLICATE):
            return None
        return ack.handle
