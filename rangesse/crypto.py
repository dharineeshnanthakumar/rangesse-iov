"""All cryptography of the scheme (SPEC Sections 3, 4 and 6.3).

This is the only module that imports ``cryptography``. Primitives:
PRF = HMAC-SHA256, KDF = HKDF-SHA256, AEAD = AES-256-GCM.
"""

from __future__ import annotations

import os
import random
import secrets
from collections.abc import MutableSequence
from dataclasses import dataclass
from typing import NamedTuple, TypeVar

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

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
    return AESGCM(key).encrypt(nonce, plaintext, ad)


def aead_decrypt(key: bytes, nonce: bytes, ct_tag: bytes, ad: bytes) -> bytes:
    if len(key) != KEY_LEN or len(nonce) != NONCE_LEN:
        raise ValueError("bad key or nonce length")
    try:
        return AESGCM(key).decrypt(nonce, ct_tag, ad)
    except InvalidTag as exc:
        raise IntegrityError("AEAD authentication failed") from exc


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
