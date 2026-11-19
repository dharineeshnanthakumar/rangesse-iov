"""TDAG over [0, M): point covers and the SRC range cover (SPEC 6.1 and 6.2)."""

from __future__ import annotations

from rangesse.encoding import Node


def _height(big_m: int) -> int:
    """H = log2 M, for M a power of two with M >= 2."""
    if big_m < 2 or big_m & (big_m - 1):
        raise ValueError("M must be a power of two, at least 2")
    return big_m.bit_length() - 1


def covers(p: int, big_m: int) -> list[Node]:
    """Every node containing point p, at most 2H nodes (6.1)."""
    h = _height(big_m)
    if not 0 <= p < big_m:
        raise ValueError("p out of range")
    nodes = [Node(0, p)]
    for k in range(1, h + 1):
        half = 1 << (k - 1)
        c = (p // half) * half
        for s in (c, c - half):
            if s >= 0 and s + (1 << k) <= big_m:
                nodes.append(Node(k, s))
    return nodes


def src(lo: int, hi: int, big_m: int) -> Node:
    """Smallest node containing [lo, hi], of size at most 4R (6.2)."""
    h = _height(big_m)
    if not 0 <= lo <= hi < big_m:
        raise ValueError("range out of bounds")
    if lo == hi:
        return Node(0, lo)
    r = hi - lo + 1
    # (r - 1).bit_length() is ceil(log2 r) for r >= 2
    for k in range(max(1, (r - 1).bit_length()), h + 1):
        half = 1 << (k - 1)
        # SPEC-QUESTION: 18  no c - half candidate: if it held [lo, hi], so would the
        # aligned level-(k-1) node starting at c, which was checked earlier
        s = (lo // half) * half
        if s + (1 << k) <= big_m and hi <= s + (1 << k) - 1:
            return Node(k, s)
    raise AssertionError("unreachable: the root always qualifies at k = H")
