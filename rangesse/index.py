"""One static batch index: build (SPEC 6.4) and query (SPEC 7.4 step 3)."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass

from rangesse import crypto
from rangesse.config import Config
from rangesse.crypto import SYSTEM_RNG, Rng
from rangesse.dictionary import (
    LabelCollision,
    Pair,
    build_dictionary,
    decrypt_list,
    i1_dummy,
    i2_dummy_source,
)
from rangesse.encoding import (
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
from rangesse.tdag import covers, src


@dataclass(frozen=True)
class IndexMeta:
    """What the PCS keeps per index and needs at query time."""

    index_id: bytes
    n: int
    m2: int
    min_ts: int
    max_ts: int
    c: tuple[int, ...] | None  # prefix counts C[0..m], local mode only


@dataclass(frozen=True)
class BuiltIndex:
    meta: IndexMeta
    i2: list[Pair]
    i1: list[Pair] | None  # remote mode only


@dataclass(frozen=True)
class IndexQueryResult:
    """F_X and the filtered tuples of one index (7.4 step 3)."""

    fetched: frozenset[bytes]  # every rid in the list, dummies and out-of-range tuples included
    ins: tuple[IndexTuple, ...]
    dels: tuple[IndexTuple, ...]
    node1: Node | None  # TDAG1 node searched, remote mode only
    node2: Node | None  # TDAG2 node searched; None when no I2 list was used


def _next_power_of_two(n: int) -> int:
    return 1 << max(1, (n - 1).bit_length())


def prefix_counts(sorted_tuples: Sequence[IndexTuple], m: int) -> tuple[int, ...]:
    """C[0..m], where C[v] is the number of tuples with a < v (6.4 step 4)."""
    counts = [0] * (m + 1)
    for t in sorted_tuples:
        counts[t.a + 1] += 1
    for v in range(m):
        counts[v + 1] += counts[v]
    return tuple(counts)


def _i1_lists(c: Sequence[int], cfg: Config) -> dict[Node, list[bytes]]:
    """(u, lo_u, hi_u) under every node in covers(u, M), per distinct value (6.4 step 5)."""
    lists: dict[Node, list[bytes]] = defaultdict(list)
    for u in range(cfg.m):
        if c[u] < c[u + 1]:
            entry = encode_i1(I1Entry(u, c[u], c[u + 1] - 1))
            for node in covers(u, cfg.big_m):
                lists[node].append(entry)
    return lists


def _i2_lists(sorted_tuples: Sequence[IndexTuple], m2: int, rng: Rng) -> dict[Node, list[bytes]]:
    """The tuple at p under every node in covers(p, M2), each list shuffled (6.4 step 3)."""
    lists: dict[Node, list[bytes]] = defaultdict(list)
    for p, t in enumerate(sorted_tuples):
        entry = encode_tuple(t)
        for node in covers(p, m2):
            lists[node].append(entry)
    for entries in lists.values():
        rng.shuffle(entries)
    return lists


def build_index(
    tuples: Sequence[IndexTuple], mk_idx: bytes, cfg: Config, rng: Rng = SYSTEM_RNG
) -> BuiltIndex:
    """Build one index from n >= 1 INS and DEL tuples, in the mode set by cfg (6.4).

    A label-prefix collision discards the attempt and rebuilds under a new index_id (6.3).
    """
    check_tuples(tuples, cfg)
    while True:
        index_id = rng.index_id()
        try:
            return build_with_keys(tuples, index_id, crypto.index_keys(mk_idx, index_id), cfg, rng)
        except LabelCollision:
            continue


def check_tuples(tuples: Sequence[IndexTuple], cfg: Config) -> None:
    if not tuples:
        raise ValueError("an index needs at least one tuple")
    for t in tuples:
        if t.op is Op.DUMMY:
            raise ValueError("input tuples must be INS or DEL")
        if not 0 <= t.a < cfg.m:
            raise ValueError("tuple value outside [0, m)")


def build_with_keys(
    tuples: Sequence[IndexTuple],
    index_id: bytes,
    keys: crypto.IndexKeys,
    cfg: Config,
    rng: Rng = SYSTEM_RNG,
) -> BuiltIndex:
    """Build one index under a given index_id and its derived keys (6.4 steps 2 to 6).

    Raises LabelCollision; the caller then draws a new index_id. Needs no master key, so a
    build worker can run it with only the keys of the one index it builds.
    """
    check_tuples(tuples, cfg)
    # Sort by a, breaking ties with a CSPRNG shuffle (sorted is stable)
    shuffled = list(tuples)
    rng.shuffle(shuffled)
    ordered = sorted(shuffled, key=lambda t: t.a)
    n = len(ordered)
    m2 = _next_power_of_two(n)
    c = prefix_counts(ordered, cfg.m)
    i2_lists = _i2_lists(ordered, m2, rng)
    i1_lists = _i1_lists(c, cfg) if cfg.i1_mode == "remote" else None
    dummy = i2_dummy_source(ordered, rng)
    i2 = build_dictionary(
        i2_lists, keys.k_lbl2, keys.k_enc2, dummy, x=cfg.x, l_lbl=cfg.l_lbl, rng=rng
    )
    i1 = None
    if i1_lists is not None:
        i1 = build_dictionary(
            i1_lists, keys.k_lbl1, keys.k_enc1, i1_dummy, x=cfg.x, l_lbl=cfg.l_lbl, rng=rng
        )
    meta = IndexMeta(
        index_id=index_id,
        n=n,
        m2=m2,
        min_ts=min(t.ts for t in ordered),
        max_ts=max(t.ts for t in ordered),
        c=c if cfg.i1_mode == "local" else None,
    )
    return BuiltIndex(meta, i2, i1)


@dataclass(frozen=True)
class BuildJob:
    """One index for a build worker: its tuples, index_id and derived keys, never a master
    key. ``seed`` is set only when the PCS runs a seeded test-mode RNG; otherwise the worker
    draws from the OS CSPRNG."""

    tuples: tuple[IndexTuple, ...]
    index_id: bytes
    keys: crypto.IndexKeys
    cfg: Config
    seed: bytes | None


def run_build_job(job: BuildJob) -> BuiltIndex | None:
    """Build worker entry point (P2 §7.3): the encrypted dictionaries, or None on a label
    collision. Module-level, so a process pool can run it."""
    rng = Rng.from_seed(job.seed)
    try:
        return build_with_keys(job.tuples, job.index_id, job.keys, job.cfg, rng)
    except LabelCollision:
        return None


def upload_index(store: StorageAPI, built: BuiltIndex) -> None:
    """Upload the dictionaries of one index (7.3 step 4)."""
    store.put_dict(built.meta.index_id, "I2", built.i2)
    if built.i1 is not None:
        store.put_dict(built.meta.index_id, "I1", built.i1)


def _positions_remote(
    store: StorageAPI, meta: IndexMeta, keys: crypto.IndexKeys, lo: int, hi: int, cfg: Config
) -> tuple[Node, tuple[int, int] | None]:
    """Round 1 of remote mode: the TDAG1 node searched and [p1, p2], if any match (7.4 3.2)."""
    node1 = src(lo, hi, cfg.big_m)
    tk1 = crypto.token(keys.k_lbl1, node1)
    values = store.search(meta.index_id, "I1", tk1)
    entries = [decode_i1(b) for b in decrypt_list(keys.k_enc1, tk1, values, cfg.l_lbl)]
    kept = [e for e in entries if not e.is_dummy and lo <= e.u <= hi]
    if not kept:
        return node1, None
    return node1, (min(e.lo for e in kept), max(e.hi for e in kept))


def query_index(
    store: StorageAPI,
    meta: IndexMeta,
    mk_idx: bytes,
    cfg: Config,
    lo: int,
    hi: int,
    t1: int | None = None,
    t2: int | None = None,
    rng: Rng = SYSTEM_RNG,
) -> IndexQueryResult:
    """Run 7.4 step 3 on one index. Raises IntegrityError on a modified value."""
    if not 0 <= lo <= hi < cfg.m:
        raise ValueError("range must satisfy 0 <= lo <= hi < m")
    keys = crypto.index_keys(mk_idx, meta.index_id)

    node1: Node | None = None
    positions: tuple[int, int] | None
    if cfg.i1_mode == "local":
        if meta.c is None:
            raise ValueError("local mode needs the index's C array")
        positions = (meta.c[lo], meta.c[hi + 1] - 1)
        if meta.c[lo] == meta.c[hi + 1]:
            return IndexQueryResult(frozenset(), (), (), None, None)  # skip this index
    else:
        node1, positions = _positions_remote(store, meta, keys, lo, hi, cfg)
        if positions is None:
            # A random token in place of tk2, so that round 2 always happens
            # SPEC-QUESTION: 21  its empty response still shows the CS there was no match
            store.search(meta.index_id, "I2", rng.randbytes(crypto.TOKEN_LEN))
            return IndexQueryResult(frozenset(), (), (), node1, None)

    node2 = src(positions[0], positions[1], meta.m2)
    tk2 = crypto.token(keys.k_lbl2, node2)
    values = store.search(meta.index_id, "I2", tk2)
    tuples = [decode_tuple(b) for b in decrypt_list(keys.k_enc2, tk2, values, cfg.l_lbl)]

    matched = [
        t
        for t in tuples
        if t.op is not Op.DUMMY
        and lo <= t.a <= hi
        and (t1 is None or t1 <= t.ts)
        and (t2 is None or t.ts <= t2)
    ]
    return IndexQueryResult(
        fetched=frozenset(t.rid for t in tuples),
        ins=tuple(t for t in matched if t.op is Op.INS),
        dels=tuple(t for t in matched if t.op is Op.DEL),
        node1=node1,
        node2=node2,
    )
