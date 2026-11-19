"""Encrypted dictionary: build, padding and PCS-side decryption (SPEC 6.3 and 6.5)."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence

from rangesse import crypto
from rangesse.crypto import SYSTEM_RNG, Rng
from rangesse.encoding import I1_DUMMY, IndexTuple, Node, Op, encode_i1, encode_tuple

Pair = tuple[bytes, bytes]  # (label, value)
DummySource = Callable[[], bytes]


class LabelCollision(Exception):
    """Two labels share their first 12 bytes: discard the index and rebuild it
    under a new index_id (6.3)."""


def padded_length(length: int, x: int) -> int:
    """x^ceil(log_x length), for length >= 1 (6.5)."""
    if length < 1 or x < 2:
        raise ValueError("need length >= 1 and x >= 2")
    target = 1
    while target < length:
        target *= x
    return target


def i2_dummy_source(tuples: Iterable[IndexTuple], rng: Rng = SYSTEM_RNG) -> DummySource:
    """Source of encoded I2 dummies (DUMMY, rid, a = 0, ts = 0) for one index (6.5).

    Each rid comes from a uniformly random INS tuple of the index; DEL tuples are
    used only when the index has no INS (a tombstone-only batch).
    """
    # SPEC-QUESTION: 10
    real = [t for t in tuples if t.op is not Op.DUMMY]
    pool = [t.rid for t in real if t.op is Op.INS] or [t.rid for t in real]
    if not pool:
        raise ValueError("an index needs at least one real tuple")

    def draw() -> bytes:
        return encode_tuple(IndexTuple(Op.DUMMY, pool[rng.below(len(pool))], 0, 0))

    return draw


def i1_dummy() -> bytes:
    """Encoded I1 dummy (0xFFFF, 0, 0) (6.5)."""
    return encode_i1(I1_DUMMY)


def build_dictionary(
    lists: Mapping[Node, Sequence[bytes]],
    k_lbl: bytes,
    k_enc: bytes,
    dummy: DummySource,
    *,
    x: int,
    l_lbl: int = 16,
    rng: Rng = SYSTEM_RNG,
) -> list[Pair]:
    """Pad and encrypt {node: [entry bytes]} into (label, value) pairs in random order.

    List order is kept as the counter order. Empty nodes are not stored. Raises
    LabelCollision before any value is encrypted under a repeated nonce.
    """
    width: int | None = None
    prefixes: set[bytes] = set()
    pairs: list[Pair] = []
    for node, entries in lists.items():
        if not entries:
            continue
        tk = crypto.token(k_lbl, node)
        for c in range(padded_length(len(entries), x)):
            plaintext = entries[c] if c < len(entries) else dummy()
            if width is None:
                width = len(plaintext)
            elif len(plaintext) != width:
                raise ValueError("dictionary entries must have one fixed width")
            lbl = crypto.label(tk, c, l_lbl)
            prefix = crypto.nonce_from_label(lbl)
            if prefix in prefixes:
                raise LabelCollision("label prefix repeated in one dictionary")
            prefixes.add(prefix)
            pairs.append((lbl, crypto.dict_encrypt(k_enc, lbl, plaintext)))
    rng.shuffle(pairs)
    return pairs


def decrypt_list(k_enc: bytes, tk: bytes, values: Sequence[bytes], l_lbl: int = 16) -> list[bytes]:
    """Decrypt a search response: values in counter order, labels recomputed from tk."""
    return [
        crypto.dict_decrypt(k_enc, crypto.label(tk, c, l_lbl), value)
        for c, value in enumerate(values)
    ]


def decrypt_pairs(k_enc: bytes, pairs: Iterable[Pair]) -> list[bytes]:
    """Decrypt a dump_dict response."""
    return [crypto.dict_decrypt(k_enc, lbl, value) for lbl, value in pairs]
