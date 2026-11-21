"""P2 §13.2 test 2: HPKE against the RFC 9180 test vector of our suite, plus the wrapper.

The suite is base mode, DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM. The library's
public API cannot fix the sender's ephemeral key, so the vector is checked in the decrypt
direction; the vector's first encryption has a non-empty AAD, which only the library's
internal decrypt-with-AAD accepts. Using it is allowed here and nowhere else. Encryption is
then covered by round trips through the vector-verified decryption.
"""

import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.bindings._rust import openssl as rust_openssl
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from rangesse import crypto
from rangesse.crypto import HpkeOpenError, HpkePrivateKey

VECTOR = Path(__file__).parent / "data" / "hpke_rfc9180_x25519_sha256_aes256gcm.json"


@pytest.fixture(scope="module")
def vector() -> dict[str, Any]:
    v: dict[str, Any] = json.loads(VECTOR.read_text())
    assert (v["mode"], v["kem_id"], v["kdf_id"], v["aead_id"]) == (0, 0x20, 1, 2)
    return v


def _h(v: dict[str, Any], name: str) -> bytes:
    return bytes.fromhex(v[name])


def _public(sk: bytes) -> bytes:
    return (
        X25519PrivateKey.from_private_bytes(sk)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )


def test_vector_key_pairs_are_consistent(vector: dict[str, Any]) -> None:
    assert _public(_h(vector, "skRm")) == _h(vector, "pkRm")
    assert _public(_h(vector, "skEm")) == _h(vector, "pkEm")
    assert _h(vector, "enc") == _h(vector, "pkEm")  # DHKEM: enc = SerializePublicKey(pkE)
    assert HpkePrivateKey(_h(vector, "skRm")).public_bytes() == _h(vector, "pkRm")


def test_rfc9180_vector_decrypts(vector: dict[str, Any]) -> None:
    suite = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
    sk = X25519PrivateKey.from_private_bytes(_h(vector, "skRm"))
    e = vector["encryptions"][0]
    sealed = _h(vector, "enc") + bytes.fromhex(e["ct"])
    pt = rust_openssl.hpke._decrypt_with_aad(
        suite, sealed, sk, info=_h(vector, "info"), aad=bytes.fromhex(e["aad"])
    )
    assert pt == bytes.fromhex(e["pt"])
    # The same bytes with any other AAD, info or key do not open
    with pytest.raises(Exception):  # noqa: B017 - the binding's own exception type
        rust_openssl.hpke._decrypt_with_aad(suite, sealed, sk, info=_h(vector, "info"), aad=b"")
    with pytest.raises(Exception):  # noqa: B017
        rust_openssl.hpke._decrypt_with_aad(
            suite, sealed, sk, info=b"other", aad=bytes.fromhex(e["aad"])
        )


def test_wrapper_uses_the_same_suite_as_the_vector(vector: dict[str, Any]) -> None:
    """Our wrapper decrypts what the vector-checked suite encrypts, and vice versa, under the
    vector's recipient key: so it is that suite, not another one."""
    suite = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
    key = HpkePrivateKey(_h(vector, "skRm"))
    sk = X25519PrivateKey.from_private_bytes(_h(vector, "skRm"))
    info = _h(vector, "info")
    for msg in (b"", b"m", bytes(range(256)) * 5):
        ours = crypto.hpke_seal(key.public_bytes(), msg, info)
        assert suite.decrypt(ours, sk, info) == msg
        theirs = suite.encrypt(msg, sk.public_key(), info)
        assert crypto.hpke_open(key, theirs, info) == msg
    other = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_128_GCM)
    with pytest.raises(HpkeOpenError):
        crypto.hpke_open(key, other.encrypt(b"m", sk.public_key(), info), info)


def test_sizes_and_fresh_ephemeral_keys() -> None:
    key = HpkePrivateKey.generate()
    a = crypto.hpke_seal(key.public_bytes(), bytes(1184), b"rangesse-env-v1")
    b = crypto.hpke_seal(key.public_bytes(), bytes(1184), b"rangesse-env-v1")
    assert len(a) == len(b) == crypto.HPKE_ENC_LEN + 1184 + crypto.TAG_LEN == 1232
    assert a[:32] != b[:32] and a != b  # a new ephemeral key per sealing


def test_open_rejects_wrong_key_info_and_tampering() -> None:
    key, other = HpkePrivateKey.generate(), HpkePrivateKey.generate()
    sealed = crypto.hpke_seal(key.public_bytes(), b"secret", b"info")
    assert crypto.hpke_open(key, sealed, b"info") == b"secret"
    with pytest.raises(HpkeOpenError):
        crypto.hpke_open(other, sealed, b"info")
    with pytest.raises(HpkeOpenError):
        crypto.hpke_open(key, sealed, b"infO")
    for i in (0, 31, 32, len(sealed) - 1):
        bad = bytearray(sealed)
        bad[i] ^= 1
        with pytest.raises(HpkeOpenError):
            crypto.hpke_open(key, bytes(bad), b"info")
    for short in (b"", sealed[:31], sealed[:47]):
        with pytest.raises(HpkeOpenError):
            crypto.hpke_open(key, short, b"info")


def test_private_key_is_never_printed() -> None:
    key = HpkePrivateKey.generate()
    assert key.raw().hex() not in repr(key) and "redacted" in repr(key)


def test_hpke_key_is_sealed_at_rest() -> None:
    key = HpkePrivateKey.generate()
    blob = crypto.seal_hpke_key(key, b"pass")
    assert blob.startswith(b"RSHK1") and key.raw() not in blob
    assert crypto.unseal_hpke_key(blob, b"pass").raw() == key.raw()
    with pytest.raises(crypto.IntegrityError):
        crypto.unseal_hpke_key(blob, b"wrong")
    # A master-key file is not an HPKE key file, and the other way round
    mk = crypto.seal_master_keys(crypto.MasterKeys.generate(), b"pass")
    with pytest.raises(crypto.IntegrityError):
        crypto.unseal_hpke_key(mk, b"pass")
    with pytest.raises(crypto.IntegrityError):
        crypto.unseal_master_keys(blob, b"pass")
    # The magic is bound as AD: relabelling a master-key file does not open
    with pytest.raises(crypto.IntegrityError):
        crypto.unseal_hpke_key(b"RSHK1" + mk[5:], b"pass")
