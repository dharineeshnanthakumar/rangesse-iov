"""All cryptography of the scheme (SPEC Sections 3, 4 and 6.3; P2 §4).

This is the only module that imports ``cryptography``. Primitives:
PRF = HMAC-SHA256, KDF = HKDF-SHA256, AEAD = AES-256-GCM, and for Phase 2
HPKE (RFC 9180, base mode, DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM),
Ed25519 and SHA-256. HPKE is the library's own implementation; nothing here
re-implements the KEM or the key schedule (P2 §12).

Leakage-only trace mode (SPEC-QUESTION 94), for generating attack traces only: inside a
``leakage_only()`` block, HPKE, Ed25519 and AES-GCM are replaced by plaintext stand-ins of the
same sizes. A stand-in "ciphertext" is the plaintext followed by a BLAKE2b tag keyed with the
key it was "encrypted" under, so a wrong key, nonce or associated data still fails to open, as
it would for the real primitive; HPKE's 32-byte encapsulation is random, as the real one is.
HMAC, HKDF, SHA-256 and every random draw are unchanged, and so is every caller: the scheme
runs the same code paths and makes the same random draws, and only the primitives' insides
change. Nothing about the result is secret. The default, everywhere, is the real primitives.
"""

from __future__ import annotations

import hashlib
import os
import random
import secrets
from collections.abc import Iterator, MutableSequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import NamedTuple, TypeVar

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hmac, hpke
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from rangesse.config import Config
from rangesse.encoding import INDEX_ID_LEN, RID_LEN, Node, encode_node, uint32

KEY_LEN = 32
NONCE_LEN = 12
TAG_LEN = 16
TOKEN_LEN = 32

T = TypeVar("T")


class IntegrityError(Exception):
    """An AEAD check failed: a ciphertext, tag, nonce or AD was altered."""


# --- Randomness ---------------------------------------------------------------


class Rng:
    """CSPRNG by default; a seeded generator only in test mode (Section 11)."""

    def __init__(self, seeded: random.Random | None = None) -> None:
        self._seeded = seeded

    @classmethod
    def from_config(cls, cfg: Config) -> Rng:
        if cfg.rng_seed is None:
            return cls()
        if not cfg.test_mode:  # Config already refuses this; keep a second guard here
            raise ValueError("seeded RNG refused outside test_mode")
        return cls(random.Random(cfg.rng_seed))  # noqa: S311 - test builds only

    @classmethod
    def from_seed(cls, seed: bytes | None) -> Rng:
        """A child RNG: seeded from ``seed`` (test mode only, see child_seed), or the CSPRNG
        when seed is None."""
        if seed is None:
            return cls()
        return cls(random.Random(seed))  # noqa: S311 - only ever from a seeded test-mode Rng

    def child_seed(self) -> bytes | None:
        """A seed for a child RNG in another process: drawn from this RNG when it is seeded
        (so test runs stay reproducible), None for the CSPRNG (the child uses the CSPRNG)."""
        return self.randbytes(32) if self._seeded is not None else None

    @property
    def is_seeded(self) -> bool:
        return self._seeded is not None

    def randbytes(self, n: int) -> bytes:
        if self._seeded is not None:
            return self._seeded.randbytes(n)
        return os.urandom(n)

    def below(self, n: int) -> int:
        """Uniform integer in [0, n)."""
        if self._seeded is not None:
            return self._seeded.randrange(n)
        return secrets.randbelow(n)

    def shuffle(self, seq: MutableSequence[T]) -> None:
        """In-place Fisher-Yates shuffle."""
        for i in range(len(seq) - 1, 0, -1):
            j = self.below(i + 1)
            seq[i], seq[j] = seq[j], seq[i]

    def rid(self) -> bytes:
        return self.randbytes(RID_LEN)

    def index_id(self) -> bytes:
        return self.randbytes(INDEX_ID_LEN)


SYSTEM_RNG = Rng()


# --- Leakage-only trace mode (SPEC-QUESTION 94) -------------------------------

_PLAINTEXT = False  # set only by leakage_only()


@contextmanager
def leakage_only() -> Iterator[None]:
    """Within this block (in this process), HPKE, Ed25519 and AES-GCM are plaintext stand-ins
    of the same sizes (see the module docstring). Only the attack-trace generator uses it."""
    global _PLAINTEXT
    previous = _PLAINTEXT
    _PLAINTEXT = True
    try:
        yield
    finally:
        _PLAINTEXT = previous


def in_leakage_only() -> bool:
    return _PLAINTEXT


def _stand_in_tag(key: bytes, *parts: bytes) -> bytes:
    """16 bytes binding the parts to the key (the stand-ins' integrity check, not secrecy)."""
    h = hashlib.blake2b(key=key[:64], digest_size=TAG_LEN)
    for part in parts:
        h.update(len(part).to_bytes(4, "big"))
        h.update(part)
    return h.digest()


# --- Primitives ---------------------------------------------------------------


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(msg)
    return h.finalize()


def hkdf_sha256(ikm: bytes, info: bytes, salt: bytes | None = None, length: int = KEY_LEN) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def prf(key: bytes, msg: bytes) -> bytes:
    """F = HMAC-SHA256, 32-byte output."""
    return hmac_sha256(key, msg)


def kdf(key: bytes, info: bytes) -> bytes:
    """HKDF-SHA256 with no salt, 32-byte output."""
    # SPEC-QUESTION: 3  salt is unspecified; None (RFC 5869 zero salt) is used
    return hkdf_sha256(key, info, None, KEY_LEN)


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, ad: bytes) -> bytes:
    """AES-256-GCM; returns ciphertext || tag."""
    if len(key) != KEY_LEN or len(nonce) != NONCE_LEN:
        raise ValueError("bad key or nonce length")
    if _PLAINTEXT:
        return plaintext + _stand_in_tag(key, nonce, ad, plaintext)
    return AESGCM(key).encrypt(nonce, plaintext, ad)


def aead_decrypt(key: bytes, nonce: bytes, ct_tag: bytes, ad: bytes) -> bytes:
    if len(key) != KEY_LEN or len(nonce) != NONCE_LEN:
        raise ValueError("bad key or nonce length")
    if _PLAINTEXT:
        body, tag = ct_tag[:-TAG_LEN], ct_tag[-TAG_LEN:]
        if len(ct_tag) < TAG_LEN or tag != _stand_in_tag(key, nonce, ad, body):
            raise IntegrityError("AEAD authentication failed")
        return body
    try:
        return AESGCM(key).decrypt(nonce, ct_tag, ad)
    except InvalidTag as exc:
        raise IntegrityError("AEAD authentication failed") from exc


def sha256(data: bytes) -> bytes:
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize()


# --- HPKE (P2 §4) -------------------------------------------------------------

HPKE_ENC_LEN = 32  # DHKEM(X25519) encapsulated key
HPKE_PUBLIC_KEY_LEN = 32
HPKE_PRIVATE_KEY_LEN = 32
_HPKE_SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)


class HpkeOpenError(Exception):
    """An HPKE ciphertext could not be opened: wrong key, wrong info, or altered bytes."""


class HpkePrivateKey:
    """The PCS's HPKE private key (X25519). Never printed, never sent anywhere."""

    def __init__(self, raw: bytes) -> None:
        if len(raw) != HPKE_PRIVATE_KEY_LEN:
            raise ValueError("HPKE private key must be 32 bytes")
        self._key = X25519PrivateKey.from_private_bytes(raw)
        self._public: bytes | None = None

    def __repr__(self) -> str:
        return "HpkePrivateKey(<redacted>)"

    @classmethod
    def generate(cls, rng: Rng = SYSTEM_RNG) -> HpkePrivateKey:
        return cls(rng.randbytes(HPKE_PRIVATE_KEY_LEN))

    def raw(self) -> bytes:
        return self._key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())

    def public_bytes(self) -> bytes:
        if self._public is None:
            self._public = _raw_public(self._key.public_key())
        return self._public


def _raw_public(key: X25519PublicKey | Ed25519PublicKey) -> bytes:
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def hpke_seal(public_key: bytes, plaintext: bytes, info: bytes) -> bytes:
    """Single-shot base-mode HPKE with empty AAD: enc (32) || ciphertext || tag (16).

    The ephemeral key comes from the library's CSPRNG; a seeded Rng cannot reach it.
    """
    if len(public_key) != HPKE_PUBLIC_KEY_LEN:
        raise ValueError("HPKE public key must be 32 bytes")
    if _PLAINTEXT:  # a random "encapsulation", as HPKE's ephemeral key is
        enc = os.urandom(HPKE_ENC_LEN)
        return enc + plaintext + _stand_in_tag(public_key, enc, info, plaintext)
    return _HPKE_SUITE.encrypt(plaintext, X25519PublicKey.from_public_bytes(public_key), info)


def hpke_open(private_key: HpkePrivateKey, sealed: bytes, info: bytes) -> bytes:
    if _PLAINTEXT:
        enc, body = sealed[:HPKE_ENC_LEN], sealed[HPKE_ENC_LEN:-TAG_LEN]
        tag = sealed[-TAG_LEN:]
        expected = _stand_in_tag(private_key.public_bytes(), enc, info, body)
        if len(sealed) < HPKE_ENC_LEN + TAG_LEN or tag != expected:
            raise HpkeOpenError("HPKE open failed")
        return body
    try:
        return _HPKE_SUITE.decrypt(sealed, private_key._key, info)
    except Exception as exc:  # the binding raises different types for short input and bad tags
        raise HpkeOpenError("HPKE open failed") from exc


# --- Ed25519 (P2 §4) ----------------------------------------------------------

ED25519_PUBLIC_KEY_LEN = 32
ED25519_SIGNATURE_LEN = 64


class SigningKey:
    """A vehicle's Ed25519 signing key."""

    def __init__(self, raw: bytes) -> None:
        if len(raw) != 32:
            raise ValueError("Ed25519 private key must be 32 bytes")
        self._key = Ed25519PrivateKey.from_private_bytes(raw)
        self._public: bytes | None = None

    def __repr__(self) -> str:
        return "SigningKey(<redacted>)"

    @classmethod
    def generate(cls, rng: Rng = SYSTEM_RNG) -> SigningKey:
        return cls(rng.randbytes(32))

    def public_bytes(self) -> bytes:
        if self._public is None:
            self._public = _raw_public(self._key.public_key())
        return self._public

    def sign(self, message: bytes) -> bytes:
        if _PLAINTEXT:
            return _stand_in_tag(self.public_bytes(), message) * 4  # 64 bytes
        return self._key.sign(message)


def check_ed25519_public_key(public_key: bytes) -> None:
    """Raises ValueError unless this is a 32-byte encoding the library accepts."""
    if len(public_key) != ED25519_PUBLIC_KEY_LEN:
        raise ValueError("Ed25519 public key must be 32 bytes")
    Ed25519PublicKey.from_public_bytes(public_key)


def ed25519_verify(public_key: bytes, signature: bytes, message: bytes) -> bool:
    if len(public_key) != ED25519_PUBLIC_KEY_LEN or len(signature) != ED25519_SIGNATURE_LEN:
        return False
    if _PLAINTEXT:
        return signature == _stand_in_tag(public_key, message) * 4
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


# --- Key hierarchy (Section 4) ------------------------------------------------


class IndexKeys(NamedTuple):
    k_lbl1: bytes
    k_enc1: bytes
    k_lbl2: bytes
    k_enc2: bytes


def index_keys(mk_idx: bytes, index_id: bytes) -> IndexKeys:
    """K_X = HKDF(MK_idx, "index" || index_id) and its four subkeys."""
    if len(index_id) != INDEX_ID_LEN:
        raise ValueError("index_id must be 16 bytes")
    k_x = kdf(mk_idx, b"index" + index_id)
    return IndexKeys(
        kdf(k_x, b"I1-label"),
        kdf(k_x, b"I1-enc"),
        kdf(k_x, b"I2-label"),
        kdf(k_x, b"I2-enc"),
    )


def payload_key(mk_pay: bytes, rid: bytes) -> bytes:
    """K_rid = HKDF(MK_pay, "payload" || rid)."""
    if len(rid) != RID_LEN:
        raise ValueError("rid must be 16 bytes")
    return kdf(mk_pay, b"payload" + rid)


# --- Encrypted dictionary helpers (6.3) ---------------------------------------


def token(k_lbl: bytes, node: Node) -> bytes:
    """tk(w) = F(K_lbl, encode(w)), 32 bytes."""
    return prf(k_lbl, encode_node(node))


def label(tk: bytes, c: int, l_lbl: int = 16) -> bytes:
    """First L_lbl bytes of F(tk, uint32(c)). Public: the CS computes this too."""
    return prf(tk, uint32(c))[:l_lbl]


def nonce_from_label(lbl: bytes) -> bytes:
    if len(lbl) < NONCE_LEN:
        raise ValueError("label shorter than a nonce")
    return lbl[:NONCE_LEN]


def dict_encrypt(k_enc: bytes, lbl: bytes, plaintext: bytes) -> bytes:
    """Value = AES-GCM(K_enc, nonce = label[:12], plaintext, AD = label)."""
    return aead_encrypt(k_enc, nonce_from_label(lbl), plaintext, lbl)


def dict_decrypt(k_enc: bytes, lbl: bytes, value: bytes) -> bytes:
    return aead_decrypt(k_enc, nonce_from_label(lbl), value, lbl)


# --- Payload encryption (Section 5) -------------------------------------------


def seal_payload(mk_pay: bytes, rid: bytes, plaintext: bytes, rng: Rng = SYSTEM_RNG) -> bytes:
    """nonce (12) || AES-GCM(K_rid, plaintext, AD = rid) || tag (16).

    K_rid encrypts exactly one payload, once; callers must persist the result
    rather than re-sealing (SPEC-QUESTION 5).
    """
    nonce = rng.randbytes(NONCE_LEN)
    return nonce + aead_encrypt(payload_key(mk_pay, rid), nonce, plaintext, rid)


def open_payload(mk_pay: bytes, rid: bytes, blob: bytes) -> bytes:
    if len(blob) < NONCE_LEN + TAG_LEN:
        raise IntegrityError("payload ciphertext too short")
    return aead_decrypt(payload_key(mk_pay, rid), blob[:NONCE_LEN], blob[NONCE_LEN:], rid)


# --- Master keys (Section 4) --------------------------------------------------

_SEAL_MAGIC = b"RSMK1"
_SEAL_SALT_LEN = 16
# SPEC-QUESTION: 4  passphrase sealing uses scrypt (HKDF is unsuitable for passphrases)
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**15, 8, 1


@dataclass(frozen=True)
class MasterKeys:
    mk_idx: bytes
    mk_pay: bytes

    def __repr__(self) -> str:  # never print key material
        return "MasterKeys(<redacted>)"

    @classmethod
    def generate(cls, rng: Rng = SYSTEM_RNG) -> MasterKeys:
        return cls(rng.randbytes(KEY_LEN), rng.randbytes(KEY_LEN))


def _passphrase_key(passphrase: bytes, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=KEY_LEN, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P).derive(
        passphrase
    )


def seal_master_keys(keys: MasterKeys, passphrase: bytes, rng: Rng = SYSTEM_RNG) -> bytes:
    """magic || salt (16) || nonce (12) || AES-GCM(scrypt(passphrase), mk_idx || mk_pay)."""
    salt = rng.randbytes(_SEAL_SALT_LEN)
    nonce = rng.randbytes(NONCE_LEN)
    ct = aead_encrypt(
        _passphrase_key(passphrase, salt), nonce, keys.mk_idx + keys.mk_pay, _SEAL_MAGIC
    )
    return _SEAL_MAGIC + salt + nonce + ct


def unseal_master_keys(blob: bytes, passphrase: bytes) -> MasterKeys:
    head = len(_SEAL_MAGIC)
    if blob[:head] != _SEAL_MAGIC:
        raise IntegrityError("not a sealed master-key file")
    salt = blob[head : head + _SEAL_SALT_LEN]
    nonce = blob[head + _SEAL_SALT_LEN : head + _SEAL_SALT_LEN + NONCE_LEN]
    ct = blob[head + _SEAL_SALT_LEN + NONCE_LEN :]
    pt = aead_decrypt(_passphrase_key(passphrase, salt), nonce, ct, _SEAL_MAGIC)
    if len(pt) != 2 * KEY_LEN:
        raise IntegrityError("sealed master-key file has wrong length")
    return MasterKeys(pt[:KEY_LEN], pt[KEY_LEN:])


# --- PCS HPKE private key at rest (P2 §4, SPEC-QUESTION 54) -------------------
# Same file format as the master keys, under its own magic, which is also the AD.

_HPKE_SEAL_MAGIC = b"RSHK1"


def seal_hpke_key(key: HpkePrivateKey, passphrase: bytes, rng: Rng = SYSTEM_RNG) -> bytes:
    """magic || salt (16) || nonce (12) || AES-GCM(scrypt(passphrase), raw private key)."""
    salt = rng.randbytes(_SEAL_SALT_LEN)
    nonce = rng.randbytes(NONCE_LEN)
    ct = aead_encrypt(_passphrase_key(passphrase, salt), nonce, key.raw(), _HPKE_SEAL_MAGIC)
    return _HPKE_SEAL_MAGIC + salt + nonce + ct


def unseal_hpke_key(blob: bytes, passphrase: bytes) -> HpkePrivateKey:
    head = len(_HPKE_SEAL_MAGIC)
    if blob[:head] != _HPKE_SEAL_MAGIC:
        raise IntegrityError("not a sealed HPKE key file")
    salt = blob[head : head + _SEAL_SALT_LEN]
    nonce = blob[head + _SEAL_SALT_LEN : head + _SEAL_SALT_LEN + NONCE_LEN]
    ct = blob[head + _SEAL_SALT_LEN + NONCE_LEN :]
    pt = aead_decrypt(_passphrase_key(passphrase, salt), nonce, ct, _HPKE_SEAL_MAGIC)
    if len(pt) != HPKE_PRIVATE_KEY_LEN:
        raise IntegrityError("sealed HPKE key file has wrong length")
    return HpkePrivateKey(pt)


# --- Bearer tokens (SPEC-QUESTION 14) -----------------------------------------
# Transport credentials, not scheme keys: the PCS and the CS store only their hashes.


def new_token() -> str:
    """A fresh bearer token, 256 bits from the OS CSPRNG."""
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """SHA-256 of a bearer token, hex. Tokens are random, so no salt or slow hash is needed."""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(token.encode("utf-8"))
    return digest.finalize().hex()


def token_matches(token: str, token_hash: str) -> bool:
    return secrets.compare_digest(hash_token(token), token_hash)
