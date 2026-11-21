"""P2 §13.2 test 1 (envelopes) and test 3 (acks)."""

import struct
from collections.abc import Iterator
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from rangesse import crypto, envelope
from rangesse.crypto import HpkePrivateKey, SigningKey
from rangesse.envelope import (
    ACK_PLAIN_LEN,
    ACK_WIRE_LEN,
    OFFSETS,
    P_ENV,
    SIG_DOMAIN,
    SIGNED_LEN,
    W_ENV,
    AckError,
    AckPlain,
    AckStatus,
    AuthFailed,
    EnvelopeBody,
    EnvType,
    OpenFailed,
)
from tests.p2_helpers import World, vid_of

VID = bytes.fromhex("a1a2a3a4a5a6a7a8")
PREV = bytes(range(100, 132))
KACK = bytes(range(200, 232))


def body(**kw: object) -> EnvelopeBody:
    base: dict[str, object] = {
        "env_type": EnvType.RECORD,
        "vid": VID,
        "seq": 0x0102030405060708,
        "rsu_id": 0x0A0B0C0D,
        "ts": 1_790_000_000_123,
        "speed": 0x1234,
        "prev_hash": PREV,
        "k_ack": KACK,
        "data": b"hello",
    }
    base.update(kw)
    return envelope.make_body(**base)  # type: ignore[arg-type]


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    w = World(tmp_path)
    yield w
    w.close()


# --- Test 1: layout -------------------------------------------------------------------


def test_sizes() -> None:
    assert (P_ENV, W_ENV, SIGNED_LEN, ACK_PLAIN_LEN, ACK_WIRE_LEN) == (1184, 1232, 1120, 33, 93)
    assert W_ENV == 32 + P_ENV + 16


def test_every_offset_of_section_5_1() -> None:
    key = SigningKey.generate()
    pt = envelope.sign(body(), key)
    assert len(pt) == P_ENV

    def at(name: str, width: int) -> bytes:
        return pt[OFFSETS[name] : OFFSETS[name] + width]

    assert OFFSETS == {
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
    assert at("type", 1) == b"\x01"
    assert at("vid", 8) == VID
    assert at("seq", 8) == bytes.fromhex("0102030405060708")
    assert at("rsu_id", 4) == bytes.fromhex("0a0b0c0d")
    assert at("ts", 8) == struct.pack(">q", 1_790_000_000_123)
    assert at("speed", 2) == bytes.fromhex("1234")
    assert at("prev_hash", 32) == PREV
    assert at("k_ack", 32) == KACK
    assert at("data_len", 4) == bytes.fromhex("00000005")
    assert at("data", 992) == b"hello" + bytes(987)
    assert at("reserved", 29) == bytes(29)
    assert at("sig", 64) == key.sign(SIG_DOMAIN + pt[:1120])
    # The fields tile the plaintext with no gap
    widths = dict(zip(OFFSETS, (1, 8, 8, 4, 8, 2, 32, 32, 4, 992, 29, 64), strict=True))
    pos = 0
    for name, off in OFFSETS.items():
        assert off == pos, name
        pos += widths[name]
    assert pos == P_ENV


def test_delete_layout() -> None:
    handle = bytes(range(16))
    b = envelope.make_delete(VID, 7, 3, 1000, PREV, KACK, handle)
    pt = b.encode()
    assert pt[0] == 0x02 and pt[29:31] == b"\x00\x00"
    assert pt[95:99] == b"\x00\x00\x00\x10" and pt[99:115] == handle and not any(pt[115:1120])


def test_negative_ts_and_field_limits() -> None:
    assert envelope.parse_body(body(ts=-5).encode()).ts == -5
    for bad in ({"seq": 2**64}, {"rsu_id": 2**32}, {"speed": 2**16}, {"ts": 2**63}):
        with pytest.raises(ValueError):
            body(**bad).encode()
    with pytest.raises(ValueError):
        body(data=bytes(993))
    with pytest.raises(ValueError):
        body(seq=0)
    with pytest.raises(ValueError):
        body(vid=b"short").encode()


def test_signature_covers_the_domain_prefix() -> None:
    key = SigningKey.generate()
    pt = envelope.sign(body(), key)
    sig, signed = pt[SIGNED_LEN:], pt[:SIGNED_LEN]
    assert crypto.ed25519_verify(key.public_bytes(), sig, SIG_DOMAIN + signed)
    assert not crypto.ed25519_verify(key.public_bytes(), sig, signed)
    assert not crypto.ed25519_verify(key.public_bytes(), sig, b"rangesse-env-sig-v2" + signed)


# --- Test 1: round trips and rejection ------------------------------------------------


def _wire(w: World, i: int, **kw: object) -> tuple[bytes, EnvelopeBody, SigningKey]:
    key = SigningKey.generate()
    w.registry.register_vehicle(vid_of(i), key.public_bytes())
    b = body(vid=vid_of(i), **kw)
    return envelope.seal(envelope.sign(b, key), w.pcs_key.public_bytes()), b, key


@pytest.mark.parametrize("data", [b"", b"x", bytes(16), bytes(range(256)) * 3 + bytes(224)])
def test_round_trip(world: World, data: bytes) -> None:
    wire, b, _ = _wire(world, 1, data=data)
    assert len(wire) == W_ENV
    opened = envelope.open_envelope(wire, world.pcs_key, world.registry.active_key)
    assert opened.body == b and opened.body.payload == data
    assert opened.digest == crypto.sha256(wire) == envelope.digest(wire)
    assert opened.record_hash == envelope.record_hash(b)
    assert envelope.format_error(opened.body) is None


@settings(max_examples=25, deadline=None)
@given(
    seq=st.integers(1, 2**64 - 1),
    rsu=st.integers(0, 2**32 - 1),
    ts=st.integers(-(2**63), 2**63 - 1),
    speed=st.integers(0, 2**16 - 1),
    data=st.binary(max_size=992),
)
def test_round_trip_property(seq: int, rsu: int, ts: int, speed: int, data: bytes) -> None:
    pcs = HpkePrivateKey.generate()
    key = SigningKey.generate()
    b = body(seq=seq, rsu_id=rsu, ts=ts, speed=speed, data=data)
    wire = envelope.seal(envelope.sign(b, key), pcs.public_bytes())
    assert len(wire) == W_ENV
    opened = envelope.open_envelope(wire, pcs, lambda v: key.public_bytes() if v == VID else None)
    assert opened.body == b


def test_tampering_anywhere_is_rejected(world: World) -> None:
    wire, _, _ = _wire(world, 1)
    for i in [*range(0, W_ENV, 37), 31, 32, W_ENV - 17, W_ENV - 1]:
        bad = bytearray(wire)
        bad[i] ^= 0x01
        with pytest.raises(OpenFailed):
            envelope.open_envelope(bytes(bad), world.pcs_key, world.registry.active_key)


@pytest.mark.parametrize("size", [0, 1, W_ENV - 1, W_ENV + 1, 2 * W_ENV])
def test_wrong_size_is_rejected(world: World, size: int) -> None:
    with pytest.raises(OpenFailed):
        envelope.open_envelope(bytes(size), world.pcs_key, world.registry.active_key)


def test_sealed_to_another_key_or_info_is_rejected(world: World) -> None:
    key = SigningKey.generate()
    world.registry.register_vehicle(VID, key.public_bytes())
    pt = envelope.sign(body(), key)
    other = HpkePrivateKey.generate()
    with pytest.raises(OpenFailed):
        envelope.open_envelope(
            envelope.seal(pt, other.public_bytes()), world.pcs_key, world.registry.active_key
        )
    wrong_info = crypto.hpke_seal(world.pcs_key.public_bytes(), pt, b"rangesse-env-v2")
    with pytest.raises(OpenFailed):
        envelope.open_envelope(wrong_info, world.pcs_key, world.registry.active_key)


def test_bad_signature_is_rejected(world: World) -> None:
    key, impostor = SigningKey.generate(), SigningKey.generate()
    world.registry.register_vehicle(VID, key.public_bytes())
    pub = world.pcs_key.public_bytes()

    def opens(pt: bytes) -> None:
        envelope.open_envelope(envelope.seal(pt, pub), world.pcs_key, world.registry.active_key)

    good = envelope.sign(body(), key)
    opens(good)
    with pytest.raises(AuthFailed):  # signed by another key
        opens(envelope.sign(body(), impostor))
    for i in (0, 9, 17, 21, 29, 31, 63, 95, 99, 1091, 1119, 1120, 1183):
        bad = bytearray(good)  # one byte of the signed part or of the signature changed
        bad[i] ^= 0x01
        with pytest.raises(AuthFailed):
            opens(bytes(bad))
    no_domain = good[:SIGNED_LEN] + key._key.sign(good[:SIGNED_LEN])
    with pytest.raises(AuthFailed):  # signature without the domain prefix
        opens(no_domain)


def test_unknown_and_revoked_vids_are_rejected(world: World) -> None:
    key = SigningKey.generate()
    pub = world.pcs_key.public_bytes()
    wire = envelope.seal(envelope.sign(body(), key), pub)
    with pytest.raises(AuthFailed):  # not registered
        envelope.open_envelope(wire, world.pcs_key, world.registry.active_key)
    world.registry.register_vehicle(VID, key.public_bytes())
    envelope.open_envelope(wire, world.pcs_key, world.registry.active_key)
    assert world.registry.revoke_vehicle(VID)
    with pytest.raises(AuthFailed):
        envelope.open_envelope(wire, world.pcs_key, world.registry.active_key)


def test_no_vid_bytes_in_the_wire_envelope(world: World) -> None:
    v = world.vehicle(1)
    seen = []
    for i in range(200):
        pending = v.record(1000 + i, 50, VID + v.vid)
        for rsu in (1, 2):
            wire = v.seal_copy(pending, rsu).wire
            assert v.vid not in wire and VID not in wire
            seen.append(wire)
    assert all(len(x) == W_ENV for x in seen)


# --- Test 1: format checks (7.2 step 3) run after authentication -------------------------


def _signed_raw(world: World, raw: bytearray) -> envelope.Opened:
    """Seal arbitrary signed bytes, as a buggy or hostile vehicle could."""
    key = SigningKey.generate()
    vid = bytes(raw[1:9])
    if world.registry.vehicle(vid) is None:
        world.registry.register_vehicle(vid, key.public_bytes())
    else:
        raise AssertionError("use a fresh vid per case")
    pt = bytes(raw) + key.sign(SIG_DOMAIN + bytes(raw))
    wire = envelope.seal(pt, world.pcs_key.public_bytes())
    return envelope.open_envelope(wire, world.pcs_key, world.registry.active_key)


@pytest.mark.parametrize(
    ("offset", "value", "reason"),
    [
        (0, b"\x03", "unknown type"),
        (0, b"\x00", "unknown type"),
        (95, (993).to_bytes(4, "big"), "data_len above 992"),
        (95, (0xFFFFFFFF).to_bytes(4, "big"), "data_len above 992"),
        (1091, b"\x01", "reserved bytes not zero"),
        (1119, b"\x01", "reserved bytes not zero"),
        (99 + 5, b"\x01", "data padding not zero"),
        (1090, b"\x01", "data padding not zero"),
    ],
)
def test_format_errors(world: World, offset: int, value: bytes, reason: str) -> None:
    raw = bytearray(body(vid=vid_of(offset * 7 + value[-1])).encode())
    raw[offset : offset + len(value)] = value
    opened = _signed_raw(world, raw)  # authenticates: format is judged afterwards
    assert envelope.format_error(opened.body) == reason


def test_delete_format(world: World) -> None:
    good = envelope.make_delete(VID, 2, 1, 5, PREV, KACK, bytes(16))
    assert envelope.format_error(good) is None
    long_data = EnvelopeBody(2, VID, 2, 1, 5, 0, PREV, KACK, 17, bytes(992))
    assert envelope.format_error(long_data) == "malformed DELETE"
    short_data = EnvelopeBody(2, VID, 2, 1, 5, 0, PREV, KACK, 15, bytes(992))
    assert envelope.format_error(short_data) == "malformed DELETE"
    with_speed = EnvelopeBody(2, VID, 2, 1, 5, 9, PREV, KACK, 16, bytes(992))
    assert envelope.format_error(with_speed) == "malformed DELETE"
    # A RECORD of 16 bytes with a speed is fine
    assert envelope.format_error(body(data=bytes(16), speed=9)) is None


# --- record_hash ---------------------------------------------------------------------


def test_record_hash_covers_content_but_not_rsu_or_k_ack() -> None:
    h = envelope.record_hash(body())
    assert h == envelope.record_hash(body(rsu_id=99, k_ack=bytes(32)))
    for change in (
        {"env_type": EnvType.DELETE, "data": bytes(16), "speed": 0},
        {"vid": bytes(8)},
        {"seq": 5},
        {"ts": 1},
        {"speed": 1},
        {"data": b"hellO"},
        {"data": b"hello\x00"},  # data_len differs, padded field identical
    ):
        assert envelope.record_hash(body(**change)) != h, change
    # prev_hash is not part of record_hash (the spec's field list leaves it out)
    assert envelope.record_hash(body(prev_hash=bytes(32))) == h
    # SPEC-QUESTION 52: the full 992-byte field, padding included
    padded = EnvelopeBody(1, VID, 1, 0, 0, 0, PREV, KACK, 1, b"a" + b"\x01" + bytes(990))
    clean = EnvelopeBody(1, VID, 1, 0, 0, 0, PREV, KACK, 1, b"a" + bytes(991))
    assert envelope.record_hash(padded) != envelope.record_hash(clean)


def test_record_hash_value() -> None:
    """Pins the exact input of P2 §5.1 so an encoding change is caught."""
    b = body()
    expected = crypto.sha256(
        b"rangesse-chain-v1"
        + b"\x01"
        + VID
        + (0x0102030405060708).to_bytes(8, "big")
        + struct.pack(">q", 1_790_000_000_123)
        + bytes.fromhex("1234")
        + (5).to_bytes(4, "big")
        + b"hello"
        + bytes(987)
    )
    assert envelope.record_hash(b) == expected


# --- Test 3: acks ----------------------------------------------------------------------


def ack(status: AckStatus = AckStatus.ACCEPTED) -> AckPlain:
    return AckPlain(status, VID, 42, bytes(range(16)))


def test_ack_layout_and_round_trip() -> None:
    d = crypto.sha256(b"envelope")
    raw = ack().encode()
    assert len(raw) == 33 and raw[0] == 0 and raw[1:9] == VID
    assert raw[9:17] == (42).to_bytes(8, "big") and raw[17:33] == bytes(range(16))
    wire = envelope.seal_ack(KACK, d, ack())
    assert len(wire) == ACK_WIRE_LEN and wire[:32] == d
    assert envelope.open_ack(KACK, d, wire) == ack()
    for status in AckStatus:
        a = AckPlain(status, VID, 1, bytes(16))
        assert envelope.open_ack(KACK, d, envelope.seal_ack(KACK, d, a)) == a


def test_only_the_holder_of_k_ack_reads_an_ack() -> None:
    d = crypto.sha256(b"envelope")
    wire = envelope.seal_ack(KACK, d, ack())
    assert VID not in wire and bytes(range(16)) not in wire
    with pytest.raises(AckError):
        envelope.open_ack(bytes(32), d, wire)
    with pytest.raises(AckError):  # wrong digest expected
        envelope.open_ack(KACK, crypto.sha256(b"other"), wire)
    relabelled = crypto.sha256(b"other") + wire[32:]  # digest swapped: AD no longer matches
    with pytest.raises(AckError):
        envelope.open_ack(KACK, crypto.sha256(b"other"), relabelled)
    for i in range(32, ACK_WIRE_LEN):
        bad = bytearray(wire)
        bad[i] ^= 1
        with pytest.raises(AckError):
            envelope.open_ack(KACK, d, bytes(bad))
    for size in (0, 92, 94):
        with pytest.raises(AckError):
            envelope.open_ack(KACK, d, bytes(size))


def test_ack_nonces_are_fresh() -> None:
    d = crypto.sha256(b"envelope")
    a, b = envelope.seal_ack(KACK, d, ack()), envelope.seal_ack(KACK, d, ack())
    assert a[32:44] != b[32:44] and a != b


def test_unknown_ack_status_is_rejected() -> None:
    d = crypto.sha256(b"envelope")
    raw = b"\x05" + ack().encode()[1:]
    nonce = bytes(12)
    wire = d + nonce + crypto.aead_encrypt(KACK, nonce, raw, d)
    with pytest.raises(AckError):
        envelope.open_ack(KACK, d, wire)


def test_hpke_info_and_signature_domain_are_the_spec_literals(world: World) -> None:
    """P2 §4 and §5.1 fix these strings; an envelope built by hand from the literals opens,
    and the envelope module's own output verifies under them."""
    key = SigningKey.generate()
    world.registry.register_vehicle(VID, key.public_bytes())
    signed = body().encode()
    pt = signed + key.sign(b"rangesse-env-sig-v1" + signed)
    wire = crypto.hpke_seal(world.pcs_key.public_bytes(), pt, b"rangesse-env-v1")
    assert envelope.open_envelope(wire, world.pcs_key, world.registry.active_key).body == body()
    ours = envelope.seal(envelope.sign(body(), key), world.pcs_key.public_bytes())
    raw = crypto.hpke_open(world.pcs_key, ours, b"rangesse-env-v1")
    assert crypto.ed25519_verify(
        key.public_bytes(), raw[SIGNED_LEN:], b"rangesse-env-sig-v1" + raw[:SIGNED_LEN]
    )
