"""Fixed-width, big-endian encodings (SPEC Sections 5, 6.1 and 6.3)."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import NamedTuple

RID_LEN = 16
INDEX_ID_LEN = 16
VID_LEN = 8
NODE_LEN = 9
TUPLE_LEN = 27
I1_ENTRY_LEN = 18
PAYLOAD_HEADER_LEN = 32
I1_DUMMY_U = 0xFFFF

_NODE = struct.Struct(">BQ")
_TUPLE = struct.Struct(">B16sHq")
_I1 = struct.Struct(">HQQ")
# SPEC-QUESTION: 2  vid(8) || ts(8) || a(2) || len(4) || then, per P2 §5.3, the ten reserved
# bytes are seq(8) || zeros(2). A Phase 1 (direct_ingest) record has seq 0.
_PAYLOAD_HEADER = struct.Struct(">8sqHIQ2x")
_UINT32 = struct.Struct(">I")

_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1

assert _NODE.size == NODE_LEN
assert _TUPLE.size == TUPLE_LEN
assert _I1.size == I1_ENTRY_LEN
assert _PAYLOAD_HEADER.size == PAYLOAD_HEADER_LEN


def _check_len(name: str, data: bytes, n: int) -> None:
    if len(data) != n:
        raise ValueError(f"{name}: expected {n} bytes, got {len(data)}")


def _check_int64(name: str, v: int) -> None:
    if not _INT64_MIN <= v <= _INT64_MAX:
        raise ValueError(f"{name} out of int64 range")


def _check_uint16(name: str, v: int) -> None:
    if not 0 <= v <= 0xFFFF:
        raise ValueError(f"{name} out of uint16 range")


def uint32(c: int) -> bytes:
    if not 0 <= c <= 0xFFFFFFFF:
        raise ValueError("counter out of uint32 range")
    return _UINT32.pack(c)


# --- TDAG node labels (6.1) ---------------------------------------------------


class Node(NamedTuple):
    """TDAG node (k, s) covering [s, s + 2^k - 1]."""

    k: int
    s: int


def encode_node(node: Node) -> bytes:
    if not 0 <= node.k <= 0xFF or not 0 <= node.s < (1 << 64):
        raise ValueError("node out of range")
    return _NODE.pack(node.k, node.s)


def decode_node(data: bytes) -> Node:
    _check_len("node", data, NODE_LEN)
    k, s = _NODE.unpack(data)
    return Node(k, s)


# --- Index tuples (Section 5) -------------------------------------------------


class Op(IntEnum):
    INS = 0x00
    DEL = 0x01
    DUMMY = 0x02


@dataclass(frozen=True, slots=True)
class IndexTuple:
    """t = (op, rid, a, ts)."""

    op: Op
    rid: bytes
    a: int
    ts: int


def encode_tuple(t: IndexTuple) -> bytes:
    _check_len("rid", t.rid, RID_LEN)
    _check_uint16("a", t.a)
    _check_int64("ts", t.ts)
    return _TUPLE.pack(int(Op(t.op)), t.rid, t.a, t.ts)


def decode_tuple(data: bytes) -> IndexTuple:
    _check_len("tuple", data, TUPLE_LEN)
    op, rid, a, ts = _TUPLE.unpack(data)
    return IndexTuple(Op(op), rid, a, ts)


# --- I1 entries (6.3) ---------------------------------------------------------


@dataclass(frozen=True, slots=True)
class I1Entry:
    """(u, lo_u, hi_u); u = 0xFFFF marks a dummy."""

    u: int
    lo: int
    hi: int

    @property
    def is_dummy(self) -> bool:
        return self.u == I1_DUMMY_U


I1_DUMMY = I1Entry(I1_DUMMY_U, 0, 0)


def encode_i1(e: I1Entry) -> bytes:
    _check_uint16("u", e.u)
    if not (0 <= e.lo < (1 << 64) and 0 <= e.hi < (1 << 64)):
        raise ValueError("I1 positions out of uint64 range")
    return _I1.pack(e.u, e.lo, e.hi)


def decode_i1(data: bytes) -> I1Entry:
    _check_len("I1 entry", data, I1_ENTRY_LEN)
    u, lo, hi = _I1.unpack(data)
    return I1Entry(u, lo, hi)


# --- Payload plaintext (Section 5) --------------------------------------------


@dataclass(frozen=True, slots=True)
class PayloadPlain:
    """(vid, ts, a, data, seq), serialised to exactly P bytes before encryption."""

    vid: bytes
    ts: int
    a: int
    data: bytes
    seq: int = 0  # P2 §5.3; 0 for a Phase 1 insert


def encode_payload(pl: PayloadPlain, p: int) -> bytes:
    _check_len("vid", pl.vid, VID_LEN)
    _check_int64("ts", pl.ts)
    _check_uint16("a", pl.a)
    if p <= PAYLOAD_HEADER_LEN:
        raise ValueError("P too small")
    if len(pl.data) > p - PAYLOAD_HEADER_LEN:
        raise ValueError(f"data longer than P - {PAYLOAD_HEADER_LEN} bytes")
    if not 0 <= pl.seq < 2**64:
        raise ValueError("seq must be a uint64")
    header = _PAYLOAD_HEADER.pack(pl.vid, pl.ts, pl.a, len(pl.data), pl.seq)
    return (header + pl.data).ljust(p, b"\x00")


def decode_payload(blob: bytes, p: int) -> PayloadPlain:
    _check_len("payload", blob, p)
    vid, ts, a, n, seq = _PAYLOAD_HEADER.unpack_from(blob)
    if any(blob[30:PAYLOAD_HEADER_LEN]):  # the two reserved bytes after seq
        raise ValueError("payload reserved bytes not zero")
    end = PAYLOAD_HEADER_LEN + n
    if end > p:
        raise ValueError("payload length field too large")
    if any(blob[end:]):
        raise ValueError("payload padding not zero")
    return PayloadPlain(vid, ts, a, blob[PAYLOAD_HEADER_LEN:end], seq)
