import pytest

from rangesse import crypto
from rangesse.config import Config, ConfigError
from rangesse.crypto import IntegrityError, MasterKeys, Rng
from rangesse.encoding import Node, encode_node

# RFC 4231, HMAC-SHA256 (case 5 is a truncated-output case and is omitted)
RFC4231 = [
    (b"\x0b" * 20, b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
    (
        b"Jefe",
        b"what do ya want for nothing?",
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    ),
    (
        b"\xaa" * 20,
        b"\xdd" * 50,
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
    ),
    (
        bytes(range(1, 26)),
        b"\xcd" * 50,
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
    ),
    (
        b"\xaa" * 131,
        b"Test Using Larger Than Block-Size Key - Hash Key First",
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
    ),
    (
        b"\xaa" * 131,
        b"This is a test using a larger than block-size key and a larger than block-size data."
        b" The key needs to be hashed before being used by the HMAC algorithm.",
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
    ),
]

# RFC 5869, HKDF-SHA256 test cases 1-3
RFC5869 = [
    (
        b"\x0b" * 22,
        bytes(range(0x00, 0x0D)),
        bytes(range(0xF0, 0xFA)),
        42,
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    ),
    (
        bytes(range(0x00, 0x50)),
        bytes(range(0x60, 0xB0)),
        bytes(range(0xB0, 0x100)),
        82,
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
        "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
        "cc30c58179ec3e87c14c01d5c1f3434f1d87",
    ),
    (
        b"\x0b" * 22,
        b"",
        b"",
        42,
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    ),
]


@pytest.mark.parametrize(("key", "msg", "expected"), RFC4231)
def test_hmac_rfc4231(key: bytes, msg: bytes, expected: str) -> None:
    assert crypto.hmac_sha256(key, msg).hex() == expected
    assert crypto.prf(key, msg).hex() == expected


@pytest.mark.parametrize(("ikm", "salt", "info", "length", "expected"), RFC5869)
def test_hkdf_rfc5869(ikm: bytes, salt: bytes, info: bytes, length: int, expected: str) -> None:
    assert crypto.hkdf_sha256(ikm, info, salt, length).hex() == expected


def test_kdf_is_unsalted_hkdf_32() -> None:
    # RFC 5869 case 3 has zero-length salt and info; HKDF output is prefix-stable
    assert crypto.kdf(b"\x0b" * 22, b"").hex() == RFC5869[2][4][:64]


def test_aead_roundtrip_and_tamper() -> None:
    key, nonce, ad = b"k" * 32, b"n" * 12, b"label-1"
    ct = crypto.aead_encrypt(key, nonce, b"secret", ad)
    assert len(ct) == len(b"secret") + crypto.TAG_LEN
    assert crypto.aead_decrypt(key, nonce, ct, ad) == b"secret"
    with pytest.raises(IntegrityError):
        crypto.aead_decrypt(key, nonce, ct, b"label-2")
    with pytest.raises(IntegrityError):
        crypto.aead_decrypt(key, b"m" * 12, ct, ad)
    for i in (0, len(ct) - 1):  # ciphertext byte and tag byte
        bad = bytearray(ct)
        bad[i] ^= 1
        with pytest.raises(IntegrityError):
            crypto.aead_decrypt(key, nonce, bytes(bad), ad)


def test_index_keys() -> None:
    mk = b"\x01" * 32
    a, b = b"\x00" * 16, b"\x00" * 15 + b"\x01"
    ka = crypto.index_keys(mk, a)
    assert ka == crypto.index_keys(mk, a)
    assert len(set(ka)) == 4 and all(len(k) == 32 for k in ka)
    assert set(ka).isdisjoint(crypto.index_keys(mk, b))
    k_x = crypto.kdf(mk, b"index" + a)
    assert ka.k_lbl2 == crypto.kdf(k_x, b"I2-label")
    with pytest.raises(ValueError):
        crypto.index_keys(mk, b"short")


def test_payload_key_per_rid() -> None:
    mk = b"\x02" * 32
    assert crypto.payload_key(mk, b"\x00" * 16) != crypto.payload_key(mk, b"\x01" * 16)
    assert crypto.payload_key(mk, b"\x00" * 16) == crypto.kdf(mk, b"payload" + b"\x00" * 16)


def test_token_label_nonce() -> None:
    k_lbl = b"\x03" * 32
    node = Node(2, 2)
    tk = crypto.token(k_lbl, node)
    assert tk == crypto.prf(k_lbl, encode_node(node)) and len(tk) == 32
    lbl = crypto.label(tk, 0)
    assert len(lbl) == 16
    assert lbl == crypto.prf(tk, b"\x00\x00\x00\x00")[:16]
    assert crypto.label(tk, 1) != lbl
    assert crypto.nonce_from_label(lbl) == lbl[:12]


def test_dict_value_binds_label() -> None:
    k_enc = b"\x04" * 32
    l0, l1 = crypto.label(b"t" * 32, 0), crypto.label(b"t" * 32, 1)
    v = crypto.dict_encrypt(k_enc, l0, b"x" * 27)
    assert len(v) == 27 + 16
    assert crypto.dict_decrypt(k_enc, l0, v) == b"x" * 27
    with pytest.raises(IntegrityError):
        crypto.dict_decrypt(k_enc, l1, v)


def test_payload_seal_open() -> None:
    mk, rid = b"\x05" * 32, b"\x06" * 16
    blob = crypto.seal_payload(mk, rid, b"p" * 1024)
    assert len(blob) == 1052
    assert crypto.open_payload(mk, rid, blob) == b"p" * 1024
    with pytest.raises(IntegrityError):
        crypto.open_payload(mk, b"\x07" * 16, blob)


def test_master_key_sealing() -> None:
    keys = MasterKeys.generate()
    blob = crypto.seal_master_keys(keys, b"correct horse")
    assert keys.mk_idx not in blob and keys.mk_pay not in blob
    assert crypto.unseal_master_keys(blob, b"correct horse") == keys
    with pytest.raises(IntegrityError):
        crypto.unseal_master_keys(blob, b"wrong")
    assert "redacted" in repr(keys)


def test_rng_seed_only_in_test_mode() -> None:
    with pytest.raises(ConfigError):
        Config(rng_seed=1)
    assert not Rng.from_config(Config()).is_seeded
    r1 = Rng.from_config(Config(test_mode=True, rng_seed=7))
    r2 = Rng.from_config(Config(test_mode=True, rng_seed=7))
    assert r1.is_seeded and r1.rid() == r2.rid()


def test_rng_shuffle_is_permutation() -> None:
    xs = list(range(50))
    Rng().shuffle(xs)
    assert sorted(xs) == list(range(50))
    assert len(Rng().rid()) == 16 and len(Rng().index_id()) == 16
