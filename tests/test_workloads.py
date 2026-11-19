"""Query workloads: their distributions and their metadata."""

from collections import Counter

import pytest

from rangesse.eval import workloads


def test_uniform_covers_every_range_equally() -> None:
    w = workloads.uniform(20_000, m=4, seed=1)
    counts = Counter((q.lo, q.hi) for q in w.queries)
    assert len(counts) == 10  # all m(m+1)/2 ranges, and only those
    assert all(0 <= lo <= hi < 4 for lo, hi in counts)
    expected = 20_000 / 10
    assert all(abs(c - expected) < 0.1 * expected for c in counts.values())


def test_fixed_width() -> None:
    for r in (1, 5, 10, 20, 50):
        w = workloads.fixed_width(r, 500, m=256, seed=2)
        assert all(q.hi - q.lo + 1 == r and q.lo >= 0 and q.hi < 256 for q in w.queries)
        assert w.meta()["R"] == r and w.name == f"fixed_width_{r}"
    with pytest.raises(ValueError):
        workloads.fixed_width(0, 1)


def test_realistic_thresholds_and_bands() -> None:
    w = workloads.realistic(1000, m=256, thresholds=(100, 120), limits=(50,), band=5, seed=3)
    assert {(q.lo, q.hi) for q in w.queries} == {(100, 255), (120, 255), (45, 55)}
    assert w.meta()["menu"] == [[100, 255], [120, 255], [45, 55]]


def test_seeds_reproduce_and_are_recorded() -> None:
    a, b = workloads.uniform(50, seed=9), workloads.uniform(50, seed=9)
    assert a.queries == b.queries and a.meta()["seed"] == 9
    c = workloads.uniform(50)
    assert workloads.uniform(50, seed=c.meta()["seed"]).queries == c.queries
    meta = a.meta()
    assert meta["name"] == "uniform" and meta["count"] == 50 and meta["distinct"] <= 50


def test_time_windows() -> None:
    w = workloads.fixed_width(5, 100, seed=4).with_windows([(1, 2), (3, 4)], seed=5)
    assert {(q.t1, q.t2) for q in w.queries} == {(1, 2), (3, 4)}
    assert w.meta()["windows"] == 2 and w.meta()["window_seed"] == 5
