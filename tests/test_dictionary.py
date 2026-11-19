from collections.abc import Callable

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from rangesse import crypto
from rangesse.config import Config
from rangesse.crypto import IntegrityError, Rng
from rangesse.dictionary import (
    LabelCollision,
    build_dictionary,
    decrypt_list,
    decrypt_pairs,
    i1_dummy,
    i2_dummy_source,
    padded_length,
)
from rangesse.encoding import (
    I1_DUMMY,
    I1_ENTRY_LEN,
    TUPLE_LEN,
    I1Entry,
    IndexTuple,
    Node,
    Op,
    decode_i1,
    decode_tuple,
    encode_i1,
    encode_tuple,
)
from rangesse.storage.api import StorageAPI
from tests.backends import new_store

pytestmark = pytest.mark.usefixtures("each_backend")

K_LBL, K_ENC = b"\x11" * 32, b"\x22" * 32
INDEX_ID = b"\x33" * 16
DUMMY_ENTRY = b"\xff" * 27


def rid(i: int) -> bytes:
    return bytes([i]) * 16


def tup(op: Op, i: int) -> IndexTuple:
    return IndexTuple(op, rid(i), 5, 100)


def seeded() -> Rng:
    return Rng.from_config(Config(test_mode=True, rng_seed=1))


def entries(n: int) -> list[bytes]:
    return [encode_tuple(tup(Op.INS, i)) for i in range(n)]


def build(lists: dict[Node, list[bytes]], x: int = 2) -> list[tuple[bytes, bytes]]:
    return build_dictionary(lists, K_LBL, K_ENC, lambda: DUMMY_ENTRY, x=x)


def search(store: StorageAPI, node: Node) -> list[bytes]:
    return store.search(INDEX_ID, "I2", crypto.token(K_LBL, node))


# --- I2 and I1 dummies (6.5, QUESTIONS #10) -----------------------------------


def test_i2_dummy_shape() -> None:
    d = decode_tuple(i2_dummy_source([tup(Op.INS, 1)])())
    assert d == IndexTuple(Op.DUMMY, rid(1), 0, 0)


def test_i2_dummy_uses_ins_rids_whenever_any_exist() -> None:
    tuples = [tup(Op.DEL, 1), tup(Op.INS, 2), tup(Op.DEL, 3), tup(Op.INS, 4), tup(Op.DEL, 5)]
    draw = i2_dummy_source(tuples, seeded())
    assert {decode_tuple(draw()).rid for _ in range(200)} == {rid(2), rid(4)}


def test_i2_dummy_falls_back_to_del_in_tombstone_only_batch() -> None:
    draw = i2_dummy_source([tup(Op.DEL, 1), tup(Op.DEL, 2)], seeded())
    assert {decode_tuple(draw()).rid for _ in range(200)} == {rid(1), rid(2)}


def test_i2_dummy_never_draws_from_dummies() -> None:
    dummy = IndexTuple(Op.DUMMY, rid(9), 0, 0)
    assert decode_tuple(i2_dummy_source([dummy, tup(Op.DEL, 1)])()).rid == rid(1)
    with pytest.raises(ValueError):
        i2_dummy_source([])
    with pytest.raises(ValueError):
        i2_dummy_source([dummy])


def test_i1_dummy() -> None:
    assert decode_i1(i1_dummy()) == I1_DUMMY


# --- Padding (6.5) ------------------------------------------------------------


@pytest.mark.parametrize(
    ("length", "x", "expected"),
    [(1, 2, 1), (2, 2, 2), (3, 2, 4), (4, 2, 4), (5, 2, 8), (1, 3, 1), (2, 3, 3), (4, 3, 9),
     (9, 3, 9), (2, 4, 4), (17, 4, 64)],
)  # fmt: skip
def test_padded_length(length: int, x: int, expected: int) -> None:
    assert padded_length(length, x) == expected


def test_padded_length_rejects() -> None:
    with pytest.raises(ValueError):
        padded_length(0, 2)
    with pytest.raises(ValueError):
        padded_length(1, 1)


@settings(max_examples=30, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(
    st.dictionaries(st.integers(0, 40).map(lambda s: Node(1, s)), st.integers(1, 40), max_size=8),
    st.sampled_from([2, 3, 4]),
)
def test_stored_lists_are_powers_of_x(sizes: dict[Node, int], x: int) -> None:
    store = new_store()
    store.put_dict(INDEX_ID, "I2", build({n: entries(c) for n, c in sizes.items()}, x))
    total = 0
    for node, count in sizes.items():
        found = search(store, node)
        assert len(found) == padded_length(count, x)
        length = len(found)
        while length % x == 0:
            length //= x
        assert length == 1
        total += len(found)
    assert len(store.dump_dict(INDEX_ID, "I2")) == total


# --- Build and search (6.3) ---------------------------------------------------


def test_search_returns_padded_list_in_counter_order() -> None:
    node = Node(2, 2)
    real = entries(3)
    store = new_store()
    store.put_dict(INDEX_ID, "I2", build({node: real, Node(0, 0): entries(1)}))
    tk = crypto.token(K_LBL, node)
    found = store.search(INDEX_ID, "I2", tk)
    assert decrypt_list(K_ENC, tk, found) == [*real, DUMMY_ENTRY]


def test_wrong_token_and_unknown_index_return_nothing() -> None:
    store = new_store()
    store.put_dict(INDEX_ID, "I2", build({Node(1, 0): entries(2)}))
    assert store.search(INDEX_ID, "I2", b"\x00" * 32) == []
    assert search(store, Node(1, 1)) == []  # empty node, right key
    assert store.search(INDEX_ID, "I1", crypto.token(K_LBL, Node(1, 0))) == []
    assert store.search(b"\x44" * 16, "I2", crypto.token(K_LBL, Node(1, 0))) == []


def test_search_stops_at_first_missing_label() -> None:
    tk = crypto.token(K_LBL, Node(1, 0))
    store = new_store()
    store.put_dict(
        INDEX_ID,
        "I2",
        [(crypto.label(tk, 0), b"v0"), (crypto.label(tk, 1), b"v1"), (crypto.label(tk, 3), b"v3")],
    )
    assert store.search(INDEX_ID, "I2", tk) == [b"v0", b"v1"]


def test_empty_lists_are_not_stored() -> None:
    assert build({Node(1, 0): []}) == []


def test_stored_entry_sizes_match_spec() -> None:
    i2 = build({Node(0, 0): entries(1)})
    assert [(len(lbl), len(v)) for lbl, v in i2] == [(16, TUPLE_LEN + 16)]
    assert len(i2[0][0]) + len(i2[0][1]) == 59
    i1 = build_dictionary({Node(0, 2): [encode_i1(I1Entry(2, 0, 2))]}, K_LBL, K_ENC, i1_dummy, x=2)
    assert len(i1[0][0]) + len(i1[0][1]) == 16 + I1_ENTRY_LEN + 16 == 50


def test_uses_nonce_from_label_and_binds_label_as_ad() -> None:
    ((lbl, value),) = build({Node(0, 0): entries(1)})
    assert crypto.aead_decrypt(K_ENC, lbl[:12], value, lbl) == entries(1)[0]


def test_upload_order_is_random_and_not_grouped_by_node() -> None:
    lists = {Node(0, i): entries(1) for i in range(32)}
    labels = [crypto.label(crypto.token(K_LBL, n), 0) for n in lists]
    pairs = build_dictionary(lists, K_LBL, K_ENC, lambda: DUMMY_ENTRY, x=2, rng=seeded())
    assert [lbl for lbl, _ in pairs] != labels
    assert sorted(lbl for lbl, _ in pairs) == sorted(labels)


def test_rejects_mixed_entry_widths() -> None:
    with pytest.raises(ValueError):
        build({Node(1, 0): [b"a" * 27, b"b" * 18]})
    with pytest.raises(ValueError):  # a dummy must match the entries
        build_dictionary({Node(1, 0): entries(3)}, K_LBL, K_ENC, i1_dummy, x=2)


def test_i2_dictionary_end_to_end_with_real_dummies() -> None:
    tuples = [tup(Op.INS, 1), tup(Op.DEL, 2), tup(Op.INS, 3)]
    node = Node(2, 0)
    pairs = build_dictionary(
        {node: [encode_tuple(t) for t in tuples]}, K_LBL, K_ENC, i2_dummy_source(tuples), x=2
    )
    tk = crypto.token(K_LBL, node)
    store = new_store()
    store.put_dict(INDEX_ID, "I2", pairs)
    got = [decode_tuple(b) for b in decrypt_list(K_ENC, tk, store.search(INDEX_ID, "I2", tk))]
    assert got[:3] == tuples
    assert got[3].op is Op.DUMMY and got[3].rid in {rid(1), rid(3)}


# --- Label collisions (6.3) ---------------------------------------------------


def colliding_label(tk: bytes, c: int, l_lbl: int = 16) -> bytes:
    """Distinct labels with the same first 12 bytes: only the prefix check can catch them."""
    return b"\xab" * 12 + crypto.prf(tk, c.to_bytes(4, "big"))[: l_lbl - 12]


def test_label_prefix_collision_signals_rebuild(monkeypatch: pytest.MonkeyPatch) -> None:
    encrypted: list[bytes] = []
    real_encrypt: Callable[[bytes, bytes, bytes], bytes] = crypto.dict_encrypt

    def counting_encrypt(k_enc: bytes, lbl: bytes, plaintext: bytes) -> bytes:
        encrypted.append(lbl)
        return real_encrypt(k_enc, lbl, plaintext)

    monkeypatch.setattr(crypto, "label", colliding_label)
    monkeypatch.setattr(crypto, "dict_encrypt", counting_encrypt)
    with pytest.raises(LabelCollision):
        build({Node(1, 0): entries(2)})
    assert len(encrypted) == 1  # the repeated nonce was never used


def test_no_collision_across_nodes_by_default() -> None:
    assert len(build({Node(0, i): entries(1) for i in range(100)})) == 100


# --- Tampering and PCS-side decryption ----------------------------------------


def test_tampered_value_fails_decryption() -> None:
    node = Node(1, 0)
    store = new_store()
    store.put_dict(INDEX_ID, "I2", build({node: entries(2)}))
    lbl, value = store.dump_dict(INDEX_ID, "I2")[0]
    store.put_dict(INDEX_ID, "I2", [(lbl, bytes([value[0] ^ 1]) + value[1:])])
    tk = crypto.token(K_LBL, node)
    with pytest.raises(IntegrityError):
        decrypt_list(K_ENC, tk, store.search(INDEX_ID, "I2", tk))
    with pytest.raises(IntegrityError):
        decrypt_pairs(K_ENC, store.dump_dict(INDEX_ID, "I2"))


def test_swapped_values_fail_decryption() -> None:
    node = Node(1, 0)
    store = new_store()
    store.put_dict(INDEX_ID, "I2", build({node: entries(2)}))
    tk = crypto.token(K_LBL, node)
    first, second = store.search(INDEX_ID, "I2", tk)
    with pytest.raises(IntegrityError):
        decrypt_list(K_ENC, tk, [second, first])


def test_truncated_response_decrypts_only_what_was_returned() -> None:
    # Omission is out of scope in Phase 1 (Section 1); the AEAD does not detect it
    node = Node(1, 0)
    store = new_store()
    store.put_dict(INDEX_ID, "I2", build({node: entries(2)}))
    tk = crypto.token(K_LBL, node)
    assert decrypt_list(K_ENC, tk, store.search(INDEX_ID, "I2", tk)[:1]) == entries(1)


def test_decrypt_pairs_returns_every_entry() -> None:
    store = new_store()
    store.put_dict(INDEX_ID, "I2", build({Node(2, 0): entries(3)}))
    assert sorted(decrypt_pairs(K_ENC, store.dump_dict(INDEX_ID, "I2"))) == sorted(
        [*entries(3), DUMMY_ENTRY]
    )


# --- Memory backend -----------------------------------------------------------


def test_payload_calls() -> None:
    store: StorageAPI = new_store()
    store.put_payloads([(rid(1), b"one"), (rid(2), b"two")])
    assert store.get_payloads([rid(2), rid(3), rid(1)]) == [
        (rid(2), b"two"),
        (rid(3), None),
        (rid(1), b"one"),
    ]
    store.delete_payloads([rid(1), rid(3)])  # a missing rid is not an error
    assert store.get_payloads([rid(1), rid(2)]) == [(rid(1), None), (rid(2), b"two")]


def test_delete_index_removes_both_dictionaries_only_for_that_index() -> None:
    other = b"\x44" * 16
    store = new_store()
    pairs = build({Node(0, 0): entries(1)})
    for index_id in (INDEX_ID, other):
        store.put_dict(index_id, "I1", pairs)
        store.put_dict(index_id, "I2", pairs)
    store.delete_index(INDEX_ID)
    store.delete_index(INDEX_ID)
    assert store.dump_dict(INDEX_ID, "I1") == [] and store.dump_dict(INDEX_ID, "I2") == []
    assert len(store.dump_dict(other, "I1")) == 1 and len(store.dump_dict(other, "I2")) == 1
