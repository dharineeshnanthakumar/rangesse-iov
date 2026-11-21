import pytest
from hypothesis import given
from hypothesis import strategies as st

from rangesse import encoding as enc
from rangesse.encoding import I1Entry, IndexTuple, Node, Op, PayloadPlain

rids = st.binary(min_size=16, max_size=16)
u16 = st.integers(0, 0xFFFF)
i64 = st.integers(-(2**63), 2**63 - 1)
u64 = st.integers(0, 2**64 - 1)


@given(st.integers(0, 255), u64)
def test_node_roundtrip(k: int, s: int) -> None:
    b = enc.encode_node(Node(k, s))
    assert len(b) == enc.NODE_LEN == 9
    assert enc.decode_node(b) == Node(k, s)


def test_node_bytes() -> None:
    assert enc.encode_node(Node(2, 258)) == bytes([2, 0, 0, 0, 0, 0, 0, 1, 2])


@given(st.sampled_from(list(Op)), rids, u16, i64)
def test_tuple_roundtrip(op: Op, rid: bytes, a: int, ts: int) -> None:
    t = IndexTuple(op, rid, a, ts)
    b = enc.encode_tuple(t)
    assert len(b) == enc.TUPLE_LEN == 27
    assert enc.decode_tuple(b) == t


def test_tuple_bytes() -> None:
    rid = bytes(range(16))
    b = enc.encode_tuple(IndexTuple(Op.DEL, rid, 0x0102, 0x0A0B0C0D0E0F1011))
    assert b == b"\x01" + rid + b"\x01\x02" + bytes.fromhex("0a0b0c0d0e0f1011")
    neg = enc.encode_tuple(IndexTuple(Op.INS, rid, 0, -1))
    assert neg[-8:] == b"\xff" * 8


def test_tuple_rejects() -> None:
    with pytest.raises(ValueError):
        enc.encode_tuple(IndexTuple(Op.INS, b"short", 0, 0))
    with pytest.raises(ValueError):
        enc.encode_tuple(IndexTuple(Op.INS, b"\x00" * 16, 0x10000, 0))
    with pytest.raises(ValueError):
        enc.encode_tuple(IndexTuple(Op.INS, b"\x00" * 16, 0, 2**63))
    with pytest.raises(ValueError):
        enc.decode_tuple(b"\x00" * 26)
    with pytest.raises(ValueError):  # unknown op
        enc.decode_tuple(b"\x07" + b"\x00" * 26)


@given(u16, u64, u64)
def test_i1_roundtrip(u: int, lo: int, hi: int) -> None:
    b = enc.encode_i1(I1Entry(u, lo, hi))
    assert len(b) == enc.I1_ENTRY_LEN == 18
    assert enc.decode_i1(b) == I1Entry(u, lo, hi)


def test_i1_bytes_and_dummy() -> None:
    assert enc.encode_i1(I1Entry(4, 3, 3)) == b"\x00\x04" + (3).to_bytes(8, "big") * 2
    assert enc.encode_i1(enc.I1_DUMMY) == b"\xff\xff" + bytes(16)
    assert enc.I1_DUMMY.is_dummy and not I1Entry(4, 3, 3).is_dummy


@given(st.binary(min_size=8, max_size=8), i64, u16, st.binary(max_size=1024 - 32))
def test_payload_roundtrip(vid: bytes, ts: int, a: int, data: bytes) -> None:
    pl = PayloadPlain(vid, ts, a, data)
    b = enc.encode_payload(pl, 1024)
    assert len(b) == 1024
    assert enc.decode_payload(b, 1024) == pl


def test_payload_layout() -> None:
    b = enc.encode_payload(PayloadPlain(b"VEHICLE1", 5, 7, b"hi"), 64)
    assert b[:8] == b"VEHICLE1"
    assert b[8:16] == (5).to_bytes(8, "big")
    assert b[16:18] == b"\x00\x07"
    assert b[18:22] == b"\x00\x00\x00\x02"
    assert b[22:32] == bytes(10)
    assert b[32:34] == b"hi" and b[34:] == bytes(30)


def test_payload_header_carries_seq() -> None:
    """P2 §5.3: the ten reserved bytes become seq (8) and two zero bytes."""
    pl = PayloadPlain(b"VEHICLE1", 5, 7, b"hi", seq=0x0102030405060708)
    b = enc.encode_payload(pl, 64)
    assert b[22:30] == bytes.fromhex("0102030405060708") and b[30:32] == bytes(2)
    assert enc.decode_payload(b, 64) == pl
    for bad_seq in (-1, 2**64):
        with pytest.raises(ValueError):
            enc.encode_payload(PayloadPlain(b"VEHICLE1", 5, 7, b"", seq=bad_seq), 64)


def test_payload_rejects() -> None:
    with pytest.raises(ValueError):
        enc.encode_payload(PayloadPlain(b"V" * 8, 0, 0, b"x" * 993), 1024)
    enc.encode_payload(PayloadPlain(b"V" * 8, 0, 0, b"x" * 992), 1024)
    with pytest.raises(ValueError):
        enc.encode_payload(PayloadPlain(b"V" * 7, 0, 0, b""), 1024)
    good = enc.encode_payload(PayloadPlain(b"V" * 8, 0, 0, b"ab"), 64)
    for i in (30, 31, 40):  # the two reserved bytes after seq (P2 §5.3), a padding byte
        bad = bytearray(good)
        bad[i] = 1
        with pytest.raises(ValueError):
            enc.decode_payload(bytes(bad), 64)
    with pytest.raises(ValueError):
        enc.decode_payload(good, 65)


def test_uint32() -> None:
    assert enc.uint32(1) == b"\x00\x00\x00\x01"
    with pytest.raises(ValueError):
        enc.uint32(2**32)
