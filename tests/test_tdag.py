import numpy as np
import pytest

from rangesse.encoding import Node
from rangesse.tdag import covers, src

SIZES = [2**h for h in range(1, 7)]  # 2, 4, ..., 64
SRC_SIZES = [2**h for h in range(1, 11)]  # 2, 4, ..., 1024


def all_nodes(big_m: int) -> list[Node]:
    """Every TDAG node, from the definition in 6.1 (independent of covers and src)."""
    h = big_m.bit_length() - 1
    nodes = [Node(0, s) for s in range(big_m)]
    for k in range(1, h + 1):
        step = 1 << (k - 1)
        nodes += [Node(k, s) for s in range(0, big_m, step) if s + (1 << k) <= big_m]
    return nodes


def contains(node: Node, lo: int, hi: int) -> bool:
    return node.s <= lo and hi <= node.s + (1 << node.k) - 1


@pytest.mark.parametrize("big_m", SIZES)
def test_covers_contains_p_and_is_bounded(big_m: int) -> None:
    h = big_m.bit_length() - 1
    for p in range(big_m):
        nodes = covers(p, big_m)
        assert all(contains(n, p, p) for n in nodes)
        assert len(nodes) <= 2 * h
        assert len(set(nodes)) == len(nodes)


@pytest.mark.parametrize("big_m", SIZES)
def test_covers_finds_every_node_containing_p(big_m: int) -> None:
    every = all_nodes(big_m)
    for p in range(big_m):
        assert set(covers(p, big_m)) == {n for n in every if contains(n, p, p)}


def brute_force_smallest(big_m: int) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """For each [lo, hi]: level, start and count of the smallest nodes containing it.

    Marks the ranges inside every TDAG node, from the root level down, so each cell
    ends up describing its lowest containing level. Tested only for lo <= hi.
    """
    best_k = np.full((big_m, big_m), -1, dtype=np.int32)
    best_s = np.zeros((big_m, big_m), dtype=np.int32)
    best_count = np.zeros((big_m, big_m), dtype=np.int32)
    every = all_nodes(big_m)
    for k in range(big_m.bit_length() - 1, -1, -1):
        count = np.zeros((big_m, big_m), dtype=np.int32)
        start = np.zeros((big_m, big_m), dtype=np.int32)
        for n in every:
            if n.k == k:
                end = n.s + (1 << k)
                count[n.s : end, n.s : end] += 1
                start[n.s : end, n.s : end] = n.s
        mask = count > 0
        best_k[mask] = k
        best_s[mask] = start[mask]
        best_count[mask] = count[mask]
    return best_k, best_s, best_count


@pytest.mark.parametrize("big_m", SRC_SIZES)
def test_src_equals_brute_force_smallest(big_m: int) -> None:
    best_k, best_s, best_count = brute_force_smallest(big_m)
    for lo in range(big_m):
        for hi in range(lo, big_m):
            assert best_count[lo, hi] == 1  # the minimum is unique, so equality is well defined
            node = src(lo, hi, big_m)
            assert node == Node(int(best_k[lo, hi]), int(best_s[lo, hi]))
            assert 1 << node.k <= 4 * (hi - lo + 1)


@pytest.mark.parametrize("big_m", SRC_SIZES)
def test_src_start_never_below_aligned_lo(big_m: int) -> None:
    # SPEC-QUESTION: 18  src never returns the c - 2^(k-1) candidate
    for lo in range(big_m):
        assert src(lo, lo, big_m) == Node(0, lo)
        for hi in range(lo + 1, big_m):
            node = src(lo, hi, big_m)
            half = 1 << (node.k - 1)
            assert node.s >= (lo // half) * half


def test_covers_3_8_section_9() -> None:
    assert covers(3, 8) == [
        Node(0, 3),
        Node(1, 3),
        Node(1, 2),
        Node(2, 2),
        Node(2, 0),
        Node(3, 0),
    ]


def test_src_worked_example_section_9() -> None:
    assert src(3, 5, 8) == Node(2, 2)
    assert src(0, 0, 2) == Node(0, 0)
    assert src(3, 4, 8) == Node(1, 3)


def test_src_right_edge() -> None:
    assert src(6, 7, 8) == Node(1, 6)
    assert src(5, 7, 8) == Node(2, 4)
    assert src(7, 7, 8) == Node(0, 7)


@pytest.mark.parametrize("big_m", [0, 1, 3, 6])
def test_rejects_bad_domain(big_m: int) -> None:
    with pytest.raises(ValueError):
        covers(0, big_m)
    with pytest.raises(ValueError):
        src(0, 0, big_m)


def test_rejects_out_of_range() -> None:
    with pytest.raises(ValueError):
        covers(8, 8)
    with pytest.raises(ValueError):
        covers(-1, 8)
    with pytest.raises(ValueError):
        src(3, 2, 8)
    with pytest.raises(ValueError):
        src(0, 8, 8)
