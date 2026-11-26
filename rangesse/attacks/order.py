"""A1: order reconstruction (A §3) from the cloud's view, with two variants.

Each query fetches, per index, one TDAG2 node's list: a contiguous run of that index's
speed-sorted records (plus, under all_l2, dummies that carry a random rid of the same index).

- PQ-tree (exact): every set is "these records are consecutive"; a set that contradicts the
  tree is dropped and counted. The result is a partial order, up to reversals of Q-nodes.
- Spectral seriation (noise-tolerant): order the records by the Fiedler vector of the graph
  Laplacian of their co-occurrence matrix. The result is a total order, up to reflection.
  Records in separate connected components are ordered per component, components one after
  another; records never fetched (no evidence) go together, in an arbitrary (rid) order, in the
  middle of the order, where they carry no orientation (SPEC-QUESTION 85).

Results are kept at checkpoints of the number of queries observed (A §3, SPEC-QUESTION 78).
"""

from __future__ import annotations

import itertools
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from typing import Any

import numpy as np
import scipy.sparse as sp
from scipy.sparse.linalg import LinearOperator, eigsh

from rangesse.attacks.ownership import Ownership, attribute, split_fetch
from rangesse.attacks.pqtree import PQTree
from rangesse.attacks.prior import A1Prior
from rangesse.attacks.views import CloudView

CHECKPOINTS = (10, 30, 100, 300, 1000, 3000, 10000)
DENSE_LIMIT = 1000  # components up to this size use a dense eigendecomposition


def _components(n: int, sets: Sequence[Sequence[int]]) -> list[list[int]]:
    parent = list(range(n))

    def find(a: int) -> int:
        while parent[a] != a:
            parent[a] = parent[parent[a]]
            a = parent[a]
        return a

    for s in sets:
        for a, b in itertools.pairwise(s):
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[ra] = rb
    groups: dict[int, list[int]] = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(i)
    return list(groups.values())


def _fiedler(members: list[int], sets: Sequence[Sequence[int]]) -> np.ndarray:
    """The Fiedler vector of one connected component's co-occurrence Laplacian."""
    local = {g: i for i, g in enumerate(members)}
    rows, cols = [], []
    for j, s in enumerate(sets):
        for g in s:
            if g in local:
                rows.append(local[g])
                cols.append(j)
    k = len(members)
    b = sp.csr_matrix(
        (np.ones(len(rows)), (rows, cols)), shape=(k, max(1, len(sets)))
    )  # record x set incidence
    memberships = np.asarray(b.sum(axis=1)).ravel()  # diagonal of B B^T (self pairs)
    degree = np.asarray(b @ (b.T @ np.ones(k))).ravel() - memberships
    if k <= DENSE_LIMIT:
        a = (b @ b.T).toarray()
        np.fill_diagonal(a, 0.0)
        lap = np.diag(degree) - a
        _, vecs = np.linalg.eigh(lap)
        return np.asarray(vecs[:, 1])
    shift = 2.0 * float(degree.max()) + 1.0

    def matvec(v: np.ndarray) -> np.ndarray:
        v = np.asarray(v).ravel()
        adj = b @ (b.T @ v) - memberships * v
        return np.asarray(shift * v - (degree * v - adj))

    op = LinearOperator((k, k), matvec=matvec, dtype=float)
    vals, vecs = eigsh(op, k=2, which="LA", tol=1e-8)
    return np.asarray(vecs[:, int(np.argmin(vals))])  # second largest of shift - L


def spectral_order(universe: Sequence[str], sets: Sequence[Collection[str]]) -> list[str]:
    """Records ordered by spectral seriation of the sets."""
    index = {r: i for i, r in enumerate(universe)}
    int_sets = [sorted(index[r] for r in s if r in index) for s in sets]
    int_sets = [s for s in int_sets if len(s) >= 2]
    touched = sorted({i for s in int_sets for i in s})
    order: list[int] = []
    comps = [c for c in _components(len(universe), int_sets) if len(c) > 1]
    comps.sort(key=lambda c: (-len(c), min(universe[i] for i in c)))
    for comp in comps:
        comp_sets = [s for s in int_sets if s[0] in set(comp)] if len(comps) > 1 else int_sets
        if len(comp) == 2:
            order.extend(sorted(comp, key=lambda i: universe[i]))
            continue
        vec = _fiedler(comp, comp_sets)
        order.extend(
            i
            for _, i in sorted(
                zip(vec.tolist(), comp, strict=True), key=lambda t: (t[0], universe[t[1]])
            )
        )
    placed = set(order)
    # SPEC-QUESTION: 85  records with no evidence go in the middle, not at an end
    unseen = [i for i in sorted(range(len(universe)), key=lambda i: universe[i]) if i not in placed]
    middle = len(order) // 2
    order[middle:middle] = unseen
    assert len(order) == len(universe) and set(touched) <= placed
    return [universe[i] for i in order]


@dataclass
class IndexOrder:
    """What A1 recovered about one index at one checkpoint."""

    index_id: str
    records: int  # rids the attacker attributes to the index
    sets: int  # non-empty fetch sets seen for it
    pq_applied: int
    pq_dropped: int
    pq_frontier: list[str]  # neutral P-node layout: A1's PQ figure (SPEC-QUESTION 82)
    pq_structure: Any
    spectral: list[str]
    hybrid: list[str]  # PQ constraints, free choices by spectral position (A2, A3)
    hybrid_span: dict[str, tuple[int, int]]  # rid -> ranks it may take in ``hybrid``
    touches: dict[str, int]  # rid -> number of this index's sets containing it


@dataclass
class A1Result:
    prior: A1Prior
    ownership: Ownership
    queries_seen: int
    checkpoints: dict[int, list[IndexOrder]] = field(default_factory=dict)


# SPEC-QUESTION: 83  under live_only, a query with a past window fetches a non-interval set
def run_a1(view: CloudView, prior: A1Prior, checkpoints: Sequence[int] = CHECKPOINTS) -> A1Result:
    """Rebuild each index's order from the queries, keeping the result for every index alive
    at each checkpoint (the q-th query the cloud saw)."""
    own = attribute(view)
    universe = {i: sorted(rids) for i, rids in own.owner.items()}
    trees: dict[str, PQTree] = {}
    sets: dict[str, list[frozenset[str]]] = {}
    result = A1Result(prior, own, len(view.queries))
    wanted = sorted(set(checkpoints))
    for q in view.queries:
        for index_id, part in split_fetch(q.fetched_rids, q.index_ids, own).items():
            if index_id not in trees:
                trees[index_id] = PQTree(universe.get(index_id, []))
            trees[index_id].reduce(part)
            sets.setdefault(index_id, []).append(part)
        seen = q.number + 1
        if seen in wanted:
            result.checkpoints[seen] = _snapshot(own, universe, trees, sets, q.time)
    return result


def _snapshot(
    own: Ownership,
    universe: dict[str, list[str]],
    trees: dict[str, PQTree],
    sets: dict[str, list[frozenset[str]]],
    t: float,
) -> list[IndexOrder]:
    out = []
    for index_id in own.alive(t):
        members = universe.get(index_id, [])
        if not members:
            continue
        tree = trees.get(index_id) or PQTree(members)
        index_sets = sets.get(index_id, [])
        spectral = spectral_order(members, index_sets)
        position = {r: float(i) for i, r in enumerate(spectral)}
        hybrid = tree.frontier(position)
        touches: dict[str, int] = {}
        for s in index_sets:
            for r in s:
                touches[r] = touches.get(r, 0) + 1
        out.append(
            IndexOrder(
                index_id=index_id,
                records=len(members),
                sets=len(index_sets),
                pq_applied=tree.applied,
                pq_dropped=tree.rejected,
                pq_frontier=tree.frontier(),
                pq_structure=tree.structure(),
                spectral=spectral,
                hybrid=hybrid,
                hybrid_span=tree.spans(hybrid),
                touches=touches,
            )
        )
    return out
