"""Envelopes and acks on the vehicle-RSU-PCS path (P2 §5.1, §5.2).

Envelope plaintext, P_ENV = 1,184 bytes, big-endian:

    0 type (1) | 1 vid (8) | 9 seq (8) | 17 rsu_id (4) | 21 ts (8) | 29 speed (2)
    31 prev_hash (32) | 63 k_ack (32) | 95 data_len (4) | 99 data (992)
    1091 reserved (29) | 1120 sig (64), Ed25519 over SIG_DOMAIN || bytes 0 to 1,119

Wire envelope, W_ENV = 1,232 bytes = HPKE enc (32) || HPKE ciphertext (1,200).
Ack wire, 93 bytes = digest (32) || nonce (12) || AES-256-GCM(k_ack, 33-byte ack, AD = digest).

RSU code must never import this module (P2 §12).
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from dataclasses import dataclass
from enum import IntEnum

from rangesse import crypto
from rangesse.crypto import SYSTEM_RNG, HpkePrivateKey, IntegrityError, Rng, SigningKey

P_ENV = 1184
W_ENV = crypto.HPKE_ENC_LEN + P_ENV + crypto.TAG_LEN  # 1,232
DIGEST_LEN = 32
VID_LEN = 8
HANDLE_LEN = 16
HASH_LEN = 32
K_ACK_LEN = 32
DATA_FIELD_LEN = 992
RESERVED_LEN = 29
SIG_LEN = 64
SIGNED_LEN = P_ENV - SIG_LEN  # 1,120
ACK_PLAIN_LEN = 33
ACK_WIRE_LEN = DIGEST_LEN + crypto.NONCE_LEN + ACK_PLAIN_LEN + crypto.TAG_LEN  # 93
ZERO_HASH = bytes(HASH_LEN)
ZERO_HANDLE = bytes(HANDLE_LEN)

HPKE_INFO = b"rangesse-env-v1"
SIG_DOMAIN = b"rangesse-env-sig-v1"
CHAIN_DOMAIN = b"rangesse-chain-v1"

# Field offsets of P2 §5.1, checked by the tests against the struct below
OFFSETS = {
    "type": 0,
    "vid": 1,
    "seq": 9,
    "rsu_id": 17,
    "ts": 21,
    "speed": 29,
    "prev_hash": 31,
    "k_ack": 63,
    "data_len": 95,
    "data": 99,
    "reserved": 1091,
    "sig": 1120,
}

_BODY = struct.Struct(">B8sQIqH32s32sI992s29s")  # the signed part, 1,120 bytes
_ACK = struct.Struct(">B8sQ16s")  # 33 bytes
assert _BODY.size == SIGNED_LEN and _ACK.size == ACK_PLAIN_LEN
assert W_ENV == 1232 and ACK_WIRE_LEN == 93


class EnvType(IntEnum):
    RECORD = 0x01
    DELETE = 0x02


class AckStatus(IntEnum):
    ACCEPTED = 0
    DUPLICATE = 1
    DELETED = 2
    DELETE_REFUSED = 3
    REJECTED = 4


class OpenFailed(Exception):
    """7.2 step 1: wrong size, or HPKE could not open it. No ack."""


class AuthFailed(Exception):
    """7.2 step 2: unregistered or revoked vid, or a bad signature. No ack."""


class AckError(Exception):
    """An ack that is the wrong size, names another digest, or fails decryption."""


@dataclass(frozen=True)
class EnvelopeBody:
    """The signed fields, exactly as on the wire. ``type`` stays a raw int so that a parsed
    envelope with an unknown type can still be authenticated and then rejected (7.2 step 3)."""

    type: int
    vid: bytes
    seq: int
    rsu_id: int
    ts: int
    speed: int
    prev_hash: bytes
    k_ack: bytes
    data_len: int
    data: bytes  # the full 992-byte field, padding included
    reserved: bytes = bytes(RESERVED_LEN)

    @property
    def payload(self) -> bytes:
        """data[:data_len]; only meaningful once format_error() returned None."""
        return self.data[: self.data_len]

    def encode(self) -> bytes:
        """The 1,120 signed bytes. Raises ValueError (via struct) on out-of-range fields."""
        if (
            len(self.vid) != VID_LEN
            or len(self.prev_hash) != HASH_LEN
            or len(self.k_ack) != K_ACK_LEN
            or len(self.data) != DATA_FIELD_LEN
            or len(self.reserved) != RESERVED_LEN
        ):
            raise ValueError("envelope field has the wrong length")
        try:
            return _BODY.pack(
                self.type,
                self.vid,
                self.seq,
                self.rsu_id,
                self.ts,
                self.speed,
                self.prev_hash,
                self.k_ack,
                self.data_len,
                self.data,
                self.reserved,
            )
        except struct.error as exc:
            raise ValueError(str(exc)) from exc


def make_body(
    env_type: EnvType,
    vid: bytes,
    seq: int,
    rsu_id: int,
    ts: int,
    speed: int,
    prev_hash: bytes,
    k_ack: bytes,
    data: bytes,
) -> EnvelopeBody:
    """A well-formed body: data zero-padded to 992 bytes, reserved bytes zero."""
    if len(data) > DATA_FIELD_LEN:
        raise ValueError("data longer than 992 bytes")
    if seq < 1:
        raise ValueError("seq starts at 1")
    padded = data + bytes(DATA_FIELD_LEN - len(data))
    return EnvelopeBody(
        int(env_type), vid, seq, rsu_id, ts, speed, prev_hash, k_ack, len(data), padded
    )


def make_record(
    vid: bytes,
    seq: int,
    rsu_id: int,
    ts: int,
    speed: int,
    prev_hash: bytes,
    k_ack: bytes,
    data: bytes,
) -> EnvelopeBody:
    return make_body(EnvType.RECORD, vid, seq, rsu_id, ts, speed, prev_hash, k_ack, data)


def make_delete(
    vid: bytes, seq: int, rsu_id: int, ts: int, prev_hash: bytes, k_ack: bytes, handle: bytes
) -> EnvelopeBody:
    """A DELETE carries the 16-byte handle as data, and speed 0 (SPEC-QUESTION 52)."""
    if len(handle) != HANDLE_LEN:
        raise ValueError("handle must be 16 bytes")
    return make_body(EnvType.DELETE, vid, seq, rsu_id, ts, 0, prev_hash, k_ack, handle)


def parse_body(signed: bytes) -> EnvelopeBody:
    """Splits the first 1,120 plaintext bytes into fields, without judging them."""
    if len(signed) != SIGNED_LEN:
        raise ValueError("signed part must be 1,120 bytes")
    return EnvelopeBody(*_BODY.unpack(signed))


def format_error(body: EnvelopeBody) -> str | None:
    """7.2 step 3. None if the body is well formed, else the reason (ack REJECTED)."""
    if body.type not in (EnvType.RECORD, EnvType.DELETE):
        return "unknown type"
    if body.data_len > DATA_FIELD_LEN:
        return "data_len above 992"
    if any(body.reserved):
        return "reserved bytes not zero"
    if any(body.data[body.data_len :]):
        return "data padding not zero"
    # SPEC-QUESTION: 52  a DELETE carries exactly a handle, and speed 0
    if body.type == EnvType.DELETE and (body.data_len != HANDLE_LEN or body.speed != 0):
        return "malformed DELETE"
    return None


def record_hash(body: EnvelopeBody) -> bytes:
    """SHA-256(CHAIN_DOMAIN || type || vid || seq || ts || speed || data_len || data).

    Leaves out rsu_id and k_ack, so a resend through another RSU keeps the chain intact.
    SPEC-QUESTION: 52  data is the full 992-byte field.
    """
    return crypto.sha256(
        CHAIN_DOMAIN
        + struct.pack(">B8sQqHI", body.type, body.vid, body.seq, body.ts, body.speed, body.data_len)
        + body.data
    )


def sign(body: EnvelopeBody, key: SigningKey) -> bytes:
    """The 1,184-byte plaintext: signed part || Ed25519(SIG_DOMAIN || signed part)."""
    signed = body.encode()
    return signed + key.sign(SIG_DOMAIN + signed)


def seal(plaintext: bytes, pcs_public_key: bytes) -> bytes:
    """HPKE-seal a signed plaintext to the PCS. Returns the 1,232-byte wire envelope."""
    if len(plaintext) != P_ENV:
        raise ValueError("envelope plaintext must be 1,184 bytes")
    wire = crypto.hpke_seal(pcs_public_key, plaintext, HPKE_INFO)
    if len(wire) != W_ENV:  # a library change must never vary the size on the wire
        raise AssertionError("HPKE output has an unexpected size")
    return wire


def digest(wire: bytes) -> bytes:
    """d = SHA-256(wire envelope): names an envelope in flushes and acks."""
    return crypto.sha256(wire)


@dataclass(frozen=True)
class Opened:
    """An envelope that passed 7.2 steps 1 and 2."""

    body: EnvelopeBody
    digest: bytes
    record_hash: bytes


def open_envelope(
    wire: bytes, key: HpkePrivateKey, active_key: Callable[[bytes], bytes | None]
) -> Opened:
    """7.2 steps 1 and 2. ``active_key(vid)`` returns the Ed25519 public key of an ACTIVE
    registered vehicle, or None. Raises OpenFailed or AuthFailed; neither gets an ack."""
    if len(wire) != W_ENV:
        raise OpenFailed("wrong envelope size")
    try:
        plaintext = crypto.hpke_open(key, wire, HPKE_INFO)
    except crypto.HpkeOpenError as exc:
        raise OpenFailed("HPKE open failed") from exc
    if len(plaintext) != P_ENV:
        raise OpenFailed("wrong plaintext size")
    signed, sig = plaintext[:SIGNED_LEN], plaintext[SIGNED_LEN:]
    body = parse_body(signed)
    public_key = active_key(body.vid)
    if public_key is None:
        raise AuthFailed("unknown or revoked vid")
    if not crypto.ed25519_verify(public_key, sig, SIG_DOMAIN + signed):
        raise AuthFailed("bad signature")
    return Opened(body, digest(wire), record_hash(body))


# --- Acks (P2 §5.2) -------------------------------------------------------------


@dataclass(frozen=True)
class AckPlain:
    status: AckStatus
    vid: bytes
    seq: int
    handle: bytes  # zeros for DELETE_REFUSED and REJECTED

    def encode(self) -> bytes:
        if len(self.vid) != VID_LEN or len(self.handle) != HANDLE_LEN:
            raise ValueError("ack field has the wrong length")
        return _ACK.pack(int(self.status), self.vid, self.seq, self.handle)

    @classmethod
    def decode(cls, raw: bytes) -> AckPlain:
        if len(raw) != ACK_PLAIN_LEN:
            raise AckError("ack plaintext must be 33 bytes")
        status, vid, seq, handle = _ACK.unpack(raw)
        try:
            return cls(AckStatus(status), vid, seq, handle)
        except ValueError as exc:
            raise AckError("unknown ack status") from exc


def seal_ack(k_ack: bytes, env_digest: bytes, ack: AckPlain, rng: Rng = SYSTEM_RNG) -> bytes:
    """d || nonce (12, random) || AES-256-GCM(k_ack, ack, AD = d). k_ack is fresh per copy,
    so a random nonce never repeats under it in practice; each retry re-seals a stored ack."""
    if len(env_digest) != DIGEST_LEN or len(k_ack) != K_ACK_LEN:
        raise ValueError("bad digest or k_ack length")
    nonce = rng.randbytes(crypto.NONCE_LEN)
    return env_digest + nonce + crypto.aead_encrypt(k_ack, nonce, ack.encode(), env_digest)


def dummy_ack(env_digest: bytes, rng: Rng = SYSTEM_RNG) -> bytes:
    """The answer for an envelope that gets no real ack (OPEN_FAILED, AUTH_FAILED,
    RSU_MISMATCH): its digest followed by 61 random bytes. It has the size and digest prefix
    of a real ack, and its tail is as random-looking as nonce || ciphertext || tag, so the
    RSU cannot tell refusals apart (SPEC-QUESTION 57). It fails to open for the vehicle,
    which treats it as no ack."""
    if len(env_digest) != DIGEST_LEN:
        raise ValueError("digest must be 32 bytes")
    return env_digest + rng.randbytes(ACK_WIRE_LEN - DIGEST_LEN)


def open_ack(k_ack: bytes, env_digest: bytes, wire: bytes) -> AckPlain:
    """Only the holder of k_ack can read an ack, and only for the digest it expects."""
    if len(wire) != ACK_WIRE_LEN:
        raise AckError("ack must be 93 bytes")
    d, nonce, ct = (
        wire[:DIGEST_LEN],
        wire[DIGEST_LEN : DIGEST_LEN + crypto.NONCE_LEN],
        wire[DIGEST_LEN + crypto.NONCE_LEN :],
    )
    if d != env_digest:
        raise AckError("ack is for another envelope")
    try:
        return AckPlain.decode(crypto.aead_decrypt(k_ack, nonce, ct, d))
    except IntegrityError as exc:
        raise AckError("ack failed authentication") from exc
