from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from rangesse import crypto
from rangesse.config import Config, I1Mode
from rangesse.crypto import IntegrityError, Rng
from rangesse.dictionary import decrypt_list, decrypt_pairs, padded_length
from rangesse.encoding import (
    I1_DUMMY,
    I1Entry,
    IndexTuple,
    Node,
    Op,
    decode_i1,
    decode_tuple,
)
from rangesse.index import BuiltIndex, build_index, prefix_counts, query_index, upload_index
from rangesse.storage.memory import MemoryStorage
from rangesse.storage.trace import TracedStorage, TraceWriter, read_trace
from rangesse.tdag import covers

MK = b"\x42" * 32
MODES: list[I1Mode] = ["local", "remote"]


def cfg(mode: I1Mode = "local", **kw: object) -> Config:
    return Config(m=8, h=3, s=2, i1_mode=mode, **kw)  # type: ignore[arg-type]


def rid(i: int) -> bytes:
    return bytes([i]) * 16


def ins(i: int, a: int, ts: int = 1000) -> IndexTuple:
    return IndexTuple(Op.INS, rid(i), a, ts)


def dele(i: int, a: int, ts: int = 1000) -> IndexTuple:
    return IndexTuple(Op.DEL, rid(i), a, ts)


def stored(tuples: list[IndexTuple], config: Config) -> tuple[MemoryStorage, BuiltIndex]:
    store = MemoryStorage()
    built = build_index(tuples, MK, config)
    upload_index(store, built)
    return store, built


def i2_list(store: MemoryStorage, built: BuiltIndex, node: Node) -> list[IndexTuple]:
    keys = crypto.index_keys(MK, built.meta.index_id)
    tk = crypto.token(keys.k_lbl2, node)
    values = store.search(built.meta.index_id, "I2", tk)
    return [decode_tuple(b) for b in decrypt_list(keys.k_enc2, tk, values)]


def i2_all(store: MemoryStorage, built: BuiltIndex) -> list[IndexTuple]:
    keys = crypto.index_keys(MK, built.meta.index_id)
    pairs = store.dump_dict(built.meta.index_id, "I2")
    return [decode_tuple(b) for b in decrypt_pairs(keys.k_enc2, pairs)]


# --- Section 9 worked example -------------------------------------------------

BATCH = [ins(0, 2), ins(1, 2), ins(2, 2), ins(3, 4), ins(4, 5), ins(5, 5)]


def test_setup_section_9() -> None:
    _, built = stored(BATCH, cfg())
    assert built.meta.n == 6 and built.meta.m2 == 8
    assert built.meta.c == (0, 0, 0, 3, 3, 4, 6, 6, 6)
    assert built.i1 is None


@pytest.mark.parametrize("mode", MODES)
def test_query_3_5_section_9(mode: I1Mode) -> None:
    store, built = stored(BATCH, cfg(mode))
    result = query_index(store, built.meta, MK, cfg(mode), 3, 5)

    assert result.node2 == Node(2, 2)
    entries = i2_list(store, built, Node(2, 2))
    assert len(entries) == 4 and all(t.op is Op.INS for t in entries)  # full node, no padding
    in_range = {rid(3), rid(4), rid(5)}
    false_positive = {t.rid for t in entries} - in_range
    assert len(false_positive) == 1
    assert false_positive <= {rid(0), rid(1), rid(2)}  # QUESTIONS #15: ties are shuffled

    assert {t.rid for t in result.ins} == in_range
    assert result.dels == ()
    assert result.fetched == in_range | false_positive


def test_remote_i1_list_section_9() -> None:
    config = cfg("remote")
    store, built = stored(BATCH, config)
    assert built.meta.c is None
    keys = crypto.index_keys(MK, built.meta.index_id)
    tk = crypto.token(keys.k_lbl1, Node(2, 2))
    values = store.search(built.meta.index_id, "I1", tk)
    assert [decode_i1(b) for b in decrypt_list(keys.k_enc1, tk, values)] == [
        I1Entry(2, 0, 2),
        I1Entry(4, 3, 3),
        I1Entry(5, 4, 5),
        I1_DUMMY,
    ]
    assert query_index(store, built.meta, MK, config, 3, 5).node1 == Node(2, 2)


def test_tokens_sent_section_9(tmp_path: Path) -> None:
    for mode, expected in (("local", ["I2"]), ("remote", ["I1", "I2"])):
        config = cfg(mode)  # type: ignore[arg-type]
        path = tmp_path / f"{mode}.jsonl"
        writer = TraceWriter(path)
        store = TracedStorage(MemoryStorage(), writer)
        built = build_index(BATCH, MK, config)
        upload_index(store, built)
        query_index(store, built.meta, MK, config, 3, 5)
        writer.close()
        searches = [r for r in read_trace(path) if r["call"] == "search"]
        assert [r["name"] for r in searches] == expected
        keys = crypto.index_keys(MK, built.meta.index_id)
        assert searches[-1]["token"] == crypto.token(keys.k_lbl2, Node(2, 2)).hex()
        if mode == "remote":
            assert searches[0]["token"] == crypto.token(keys.k_lbl1, Node(2, 2)).hex()
            assert searches[0]["sizes"]["resp_count"] == 4
        assert searches[-1]["sizes"]["resp_count"] == 4


@pytest.mark.parametrize("mode", MODES)
def test_tombstone_batch_section_9(mode: I1Mode) -> None:
    store, built = stored([dele(4, 5)], cfg(mode))
    assert built.meta.n == 1 and built.meta.m2 == 2
    if mode == "local":
        assert built.meta.c is not None
        assert built.meta.c[3] == 0 and built.meta.c[6] == 1
    result = query_index(store, built.meta, MK, cfg(mode), 3, 5)
    assert result.node2 == Node(0, 0)
    assert result.ins == () and {t.rid for t in result.dels} == {rid(4)}


@pytest.mark.parametrize("mode", MODES)
def test_merged_index_has_no_false_positive_section_9(mode: I1Mode) -> None:
    tuples = [ins(0, 2), ins(1, 2), ins(2, 2), ins(3, 4), ins(5, 5)]
    store, built = stored(tuples, cfg(mode))
    assert built.meta.m2 == 8
    result = query_index(store, built.meta, MK, cfg(mode), 3, 5)
    assert result.node2 == Node(1, 3)
    assert result.fetched == {rid(3), rid(5)}
    assert {t.rid for t in result.ins} == {rid(3), rid(5)}


# --- Build (6.4) --------------------------------------------------------------


def test_prefix_counts() -> None:
    assert prefix_counts([ins(0, 0), ins(1, 7)], 8) == (0, 1, 1, 1, 1, 1, 1, 1, 2)


@pytest.mark.parametrize(("n", "m2"), [(1, 2), (2, 2), (3, 4), (4, 4), (5, 8), (9, 16), (16, 16)])
def test_m2_and_time_range(n: int, m2: int) -> None:
    tuples = [ins(i, i % 8, ts=500 + i) for i in range(n)]
    built = build_index(tuples, MK, cfg())
    assert built.meta.m2 == m2
    assert (built.meta.min_ts, built.meta.max_ts) == (500, 500 + n - 1)


@pytest.mark.parametrize("n", [*range(1, 18), 32, 33])
def test_only_nodes_crossing_n_get_dummies(n: int) -> None:
    tuples = [ins(i, i % 8) for i in range(n)]
    store, built = stored(tuples, cfg())
    m2 = built.meta.m2
    nodes = {node for p in range(m2) for node in covers(p, m2)}
    for node in nodes:
        size = 1 << node.k
        real = max(0, min(n, node.s + size) - node.s)
        entries = i2_list(store, built, node)
        if real == 0:
            assert entries == []
        else:
            assert len(entries) == padded_length(real, 2)
            dummies = sum(t.op is Op.DUMMY for t in entries)
            assert dummies == len(entries) - real
            if node.s + size <= n:
                assert dummies == 0 and len(entries) == size


def test_dictionaries_are_padded_to_powers_of_x_for_other_bases() -> None:
    config = cfg("remote", x=3)
    tuples = [ins(i, i % 8) for i in range(7)]
    store, built = stored(tuples, config)
    m2, keys = built.meta.m2, crypto.index_keys(MK, built.meta.index_id)
    for node in {n for p in range(m2) for n in covers(p, m2)}:
        length = len(store.search(built.meta.index_id, "I2", crypto.token(keys.k_lbl2, node)))
        assert length in (0, 1, 3, 9, 27)


def test_i2_dummies_use_ins_rids_when_any_exist() -> None:
    tuples = [dele(0, 1), ins(1, 2), dele(2, 3), ins(3, 4), dele(4, 5)]
    store, built = stored(tuples, cfg())
    dummies = [t for t in i2_all(store, built) if t.op is Op.DUMMY]
    assert dummies
    assert {t.rid for t in dummies} <= {rid(1), rid(3)}
    assert all(t.a == 0 and t.ts == 0 for t in dummies)


def test_i2_dummies_fall_back_to_del_in_tombstone_only_batch() -> None:
    tuples = [dele(0, 1), dele(1, 2), dele(2, 3)]
    store, built = stored(tuples, cfg())
    dummies = [t for t in i2_all(store, built) if t.op is Op.DUMMY]
    assert dummies
    assert {t.rid for t in dummies} <= {rid(0), rid(1), rid(2)}


def test_each_tuple_appears_under_every_covering_node() -> None:
    store, built = stored(BATCH, cfg())
    real = [t for t in i2_all(store, built) if t.op is not Op.DUMMY]
    assert {t.rid for t in real} == {t.rid for t in BATCH}
    # Position 3 has six covering nodes in M2 = 8; r3 is the only tuple with a = 4
    assert sum(t.rid == rid(3) for t in real) == len(covers(3, 8))


def test_ties_are_shuffled() -> None:
    first_rids = set()
    for seed in range(30):
        rng = Rng.from_config(Config(test_mode=True, rng_seed=seed))
        store = MemoryStorage()
        built = build_index([ins(i, 2) for i in range(4)], MK, cfg(), rng)
        upload_index(store, built)
        first_rids.add(i2_list(store, built, Node(0, 0))[0].rid)
    assert len(first_rids) > 1


def test_fresh_index_id_key_and_labels_per_build() -> None:
    a, b = build_index(BATCH, MK, cfg()), build_index(BATCH, MK, cfg())
    assert a.meta.index_id != b.meta.index_id
    assert {lbl for lbl, _ in a.i2}.isdisjoint(lbl for lbl, _ in b.i2)


@pytest.mark.parametrize(
    "bad",
    [[], [IndexTuple(Op.DUMMY, rid(0), 0, 0)], [ins(0, 8)], [ins(0, -1)]],
)
def test_build_rejects(bad: list[IndexTuple]) -> None:
    with pytest.raises(ValueError):
        build_index(bad, MK, cfg())


def test_label_collision_rebuilds_under_new_index_id(monkeypatch: pytest.MonkeyPatch) -> None:
    real_label, real_keys = crypto.label, crypto.index_keys
    ids: list[bytes] = []

    def tracking_keys(mk_idx: bytes, index_id: bytes) -> crypto.IndexKeys:
        ids.append(index_id)
        return real_keys(mk_idx, index_id)

    def colliding_on_first_attempt(tk: bytes, c: int, l_lbl: int = 16) -> bytes:
        lbl = real_label(tk, c, l_lbl)
        return b"\xab" * 12 + lbl[12:] if len(ids) == 1 else lbl

    monkeypatch.setattr(crypto, "index_keys", tracking_keys)
    monkeypatch.setattr(crypto, "label", colliding_on_first_attempt)
    built = build_index(BATCH, MK, cfg())
    monkeypatch.undo()

    assert len(ids) == 2 and ids[0] != ids[1]
    assert built.meta.index_id == ids[1]
    store = MemoryStorage()
    upload_index(store, built)
    assert {t.rid for t in query_index(store, built.meta, MK, cfg(), 3, 5).ins} == {
        rid(3),
        rid(4),
        rid(5),
    }


# --- Random upload order (6.3) ------------------------------------------------


@pytest.mark.parametrize("name", ["I1", "I2"])
def test_entries_are_uploaded_in_random_order(name: str) -> None:
    """The root's first entry lands anywhere in the upload, and lists are not kept together."""
    config = cfg("remote")
    tuples = [ins(i, i) for i in range(8)]
    ranks = set()
    for _ in range(30):
        built = build_index(tuples, MK, config)
        keys = crypto.index_keys(MK, built.meta.index_id)
        k_lbl = keys.k_lbl1 if name == "I1" else keys.k_lbl2
        pairs = built.i1 if name == "I1" else built.i2
        assert pairs is not None
        uploaded = [lbl for lbl, _ in pairs]
        tk = crypto.token(k_lbl, Node(3, 0))
        root = [crypto.label(tk, c) for c in range(8)]
        assert set(root) <= set(uploaded)
        ranks.add(uploaded.index(root[0]))
        positions = sorted(uploaded.index(lbl) for lbl in root)
        assert positions != list(range(positions[0], positions[0] + 8))
    assert len(ranks) > 5


# --- Query (7.4 step 3) -------------------------------------------------------


def test_local_mode_skips_empty_index_without_a_cs_call(tmp_path: Path) -> None:
    path = tmp_path / "t.jsonl"
    writer = TraceWriter(path)
    store = TracedStorage(MemoryStorage(), writer)
    built = build_index(BATCH, MK, cfg())
    upload_index(store, built)
    result = query_index(store, built.meta, MK, cfg(), 6, 7)
    writer.close()
    assert result.fetched == frozenset() and result.node2 is None
    assert not [r for r in read_trace(path) if r["call"] == "search"]


def test_remote_mode_sends_random_token_when_nothing_matches(tmp_path: Path) -> None:
    config = cfg("remote")
    path = tmp_path / "t.jsonl"
    writer = TraceWriter(path)
    store = TracedStorage(MemoryStorage(), writer)
    built = build_index(BATCH, MK, config)
    upload_index(store, built)
    results = [query_index(store, built.meta, MK, config, 6, 7) for _ in range(2)]
    writer.close()
    assert all(r.fetched == frozenset() and r.node2 is None for r in results)
    searches = [r for r in read_trace(path) if r["call"] == "search"]
    assert [r["name"] for r in searches] == ["I1", "I2", "I1", "I2"]
    assert searches[1]["sizes"]["resp_count"] == 0
    assert len(searches[1]["token"]) == 64
    assert searches[1]["token"] != searches[3]["token"]  # fresh each time


@pytest.mark.parametrize("mode", MODES)
def test_time_window_filters_tuples_but_keeps_fetch_set(mode: I1Mode) -> None:
    tuples = [ins(0, 4, ts=100), ins(1, 4, ts=200), dele(2, 4, ts=300)]
    store, built = stored(tuples, cfg(mode))
    result = query_index(store, built.meta, MK, cfg(mode), 4, 4, t1=150, t2=250)
    assert {t.rid for t in result.ins} == {rid(1)} and result.dels == ()
    assert {rid(0), rid(1), rid(2)} <= result.fetched
    only_lower = query_index(store, built.meta, MK, cfg(mode), 4, 4, t1=150)
    assert {t.rid for t in only_lower.ins} == {rid(1)}
    assert {t.rid for t in only_lower.dels} == {rid(2)}
    only_upper = query_index(store, built.meta, MK, cfg(mode), 4, 4, t2=150)
    assert {t.rid for t in only_upper.ins} == {rid(0)} and only_upper.dels == ()


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("name", ["I1", "I2"])
def test_tampered_value_raises_integrity_error(mode: I1Mode, name: str) -> None:
    if mode == "local" and name == "I1":
        pytest.skip("local mode has no I1 dictionary")
    store, built = stored([ins(0, 4)], cfg(mode))
    index_id = built.meta.index_id
    pairs = store.dump_dict(index_id, name)  # type: ignore[arg-type]
    tampered = [(lbl, bytes([v[0] ^ 1]) + v[1:]) for lbl, v in pairs]
    store.put_dict(index_id, name, tampered)  # type: ignore[arg-type]
    with pytest.raises(IntegrityError):
        query_index(store, built.meta, MK, cfg(mode), 4, 4)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(("lo", "hi"), [(-1, 3), (5, 4), (0, 8)])
def test_query_rejects_bad_range(mode: I1Mode, lo: int, hi: int) -> None:
    store, built = stored([ins(0, 4)], cfg(mode))
    with pytest.raises(ValueError):
        query_index(store, built.meta, MK, cfg(mode), lo, hi)


records = st.lists(
    st.tuples(st.sampled_from([Op.INS, Op.DEL]), st.integers(0, 15), st.integers(0, 20)),
    min_size=1,
    max_size=40,
)


@settings(max_examples=60, deadline=None)
@given(
    records,
    st.sampled_from(MODES),
    st.sampled_from([2, 3, 4]),
    st.integers(0, 15),
    st.integers(0, 15),
    st.none() | st.integers(0, 20),
    st.none() | st.integers(0, 20),
)
def test_single_index_query_matches_plaintext_filter(
    rows: list[tuple[Op, int, int]],
    mode: I1Mode,
    x: int,
    a: int,
    b: int,
    t1: int | None,
    t2: int | None,
) -> None:
    lo, hi = min(a, b), max(a, b)
    config = Config(m=16, h=4, x=x, i1_mode=mode)
    tuples = [
        IndexTuple(op, i.to_bytes(16, "big"), value, ts) for i, (op, value, ts) in enumerate(rows)
    ]
    store = MemoryStorage()
    built = build_index(tuples, MK, config)
    upload_index(store, built)
    result = query_index(store, built.meta, MK, config, lo, hi, t1, t2)

    def expected(op: Op) -> set[bytes]:
        return {
            t.rid
            for t in tuples
            if t.op is op
            and lo <= t.a <= hi
            and (t1 is None or t1 <= t.ts)
            and (t2 is None or t.ts <= t2)
        }

    got_ins, got_del = [t.rid for t in result.ins], [t.rid for t in result.dels]
    assert sorted(got_ins) == sorted(expected(Op.INS))  # no duplicates, dummies or misses
    assert sorted(got_del) == sorted(expected(Op.DEL))
    in_range = {t.rid for t in tuples if lo <= t.a <= hi}
    assert in_range <= result.fetched
    assert result.fetched <= {t.rid for t in tuples}
