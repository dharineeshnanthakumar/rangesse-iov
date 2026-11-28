"""The PQ-tree against brute force (docs/ATTACKS.md §3 correctness check): for n <= 8, the
orders the tree allows are exactly the permutations in which every accepted set is
consecutive, and a set is rejected exactly when no such permutation exists."""

from __future__ import annotations

import itertools
import random

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from rangesse.attacks.pqtree import PQTree


def consecutive(perm: tuple[int, ...], s: set[int]) -> bool:
    pos = sorted(perm.index(v) for v in s)
    return pos[-1] - pos[0] == len(pos) - 1


def brute(n: int, accepted: list[set[int]]) -> set[tuple[int, ...]]:
    return {p for p in itertools.permutations(range(n)) if all(consecutive(p, a) for a in accepted)}


def run_and_compare(n: int, sets: list[set[int]]) -> None:
    tree = PQTree(range(n))
    accepted: list[set[int]] = []
    for s in sets:
        feasible = bool(brute(n, [*accepted, s]))
        before = tree.structure()
        assert tree.reduce(s) == feasible, (n, sets, s)
        if feasible:
            accepted.append(s)
        else:
            assert tree.structure() == before  # a rejected set leaves the tree as it was
        orders = list(tree.orders())
        assert len(orders) == len(set(orders))  # each allowed order once
        assert set(orders) == brute(n, accepted), (n, sets, s, tree.structure())
        assert tuple(tree.frontier()) in set(orders)
    assert tree.rejected == len(sets) - len(accepted)


@st.composite
def families(draw: st.DrawFn) -> tuple[int, list[set[int]]]:
    n = draw(st.integers(1, 8))
    hidden = draw(st.permutations(list(range(n))))
    sets = []
    for _ in range(draw(st.integers(1, 8))):
        if draw(st.booleans()) and draw(st.integers(0, 5)) == 0:
            sets.append(set(draw(st.lists(st.integers(0, n - 1), min_size=1, max_size=n))))
        else:
            a = draw(st.integers(0, n - 1))
            b = draw(st.integers(a, n - 1))
            sets.append(set(hidden[a : b + 1]))
    return n, sets


@settings(max_examples=400, deadline=None)
@given(families())
def test_matches_brute_force_on_interval_families(case: tuple[int, list[set[int]]]) -> None:
    run_and_compare(*case)


@settings(max_examples=300, deadline=None)
@given(
    st.integers(1, 7).flatmap(
        lambda n: st.tuples(
            st.just(n),
            st.lists(st.sets(st.integers(0, n - 1), min_size=1), min_size=1, max_size=6),
        )
    )
)
def test_matches_brute_force_on_arbitrary_sets(case: tuple[int, list[set[int]]]) -> None:
    run_and_compare(*case)


def test_known_cases() -> None:
    # Intervals of a path pin the order up to reversal: one Q-node
    t = PQTree(range(5))
    for s in ({0, 1}, {1, 2}, {2, 3}, {3, 4}):
        assert t.reduce(s)
    assert set(t.orders()) == {(0, 1, 2, 3, 4), (4, 3, 2, 1, 0)}
    assert t.structure() == ("Q", [0, 1, 2, 3, 4]) or t.structure() == ("Q", [4, 3, 2, 1, 0])
    # A contradiction: a "star" around 2 cannot be consecutive
    assert not t.reduce({0, 2, 4})
    assert t.rejected == 1 and len(set(t.orders())) == 2
    # Nested sets anchored at one end give only P-nodes: no order is fixed
    nested = PQTree(range(5))
    for s in ({3, 4}, {2, 3, 4}, {1, 2, 3, 4}):
        assert nested.reduce(s)
    assert "Q" not in repr(nested.structure())


def test_frontier_carries_no_template_order() -> None:
    """A P-node's children are laid out by their smallest label, so the frontier of a
    laminar family does not depend on the order the sets came in."""
    sets = [{3, 4}, {2, 3, 4}, {0, 1}]
    a, b = PQTree(range(5)), PQTree(range(5))
    for s in sets:
        a.reduce(s)
    for s in reversed(sets):
        b.reduce(s)
    assert a.frontier() == b.frontier()


@pytest.mark.parametrize("n", [50, 200])
def test_large_interval_family_recovers_the_order(n: int) -> None:
    rng = random.Random(n)
    hidden = list(range(n))
    rng.shuffle(hidden)
    t = PQTree(range(n))
    windows = [set(hidden[i : i + 2]) for i in range(n - 1)]  # every adjacent pair pins it
    windows += [set(hidden[i : i + 3 + rng.randint(0, 3)]) for i in range(n - 3)]
    rng.shuffle(windows)
    for s in windows:
        assert t.reduce(s)
    frontier = t.frontier()
    assert frontier in (hidden, hidden[::-1])


def test_spans_of_free_and_fixed_leaves() -> None:
    """SPEC-QUESTION 86: a leaf whose parent is a P-node may take any position in that P-node's
    block; a leaf under a Q-node is fixed."""
    t = PQTree(range(6))
    for s in ({0, 1}, {1, 2}, {0, 1, 2, 3}):
        assert t.reduce(s)
    order = t.frontier()
    spans = t.spans(order)
    pos = {v: i for i, v in enumerate(order)}
    for v in (0, 1, 2):  # the Q-node (0, 1, 2): fixed
        assert spans[v] == (pos[v], pos[v])
    # 3 sits in a P-node with the Q-node's block; 4 and 5 in the root P-node: anywhere
    lo3, hi3 = spans[3]
    assert (hi3 - lo3) == 3 and lo3 <= pos[3] <= hi3
    assert spans[4] == spans[5] == (0, 5)
