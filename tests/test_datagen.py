"""The synthetic speed generator and the CSV loader (spec section 12, "Data")."""

import csv
from pathlib import Path

import numpy as np
import pytest

from rangesse.datagen.speeds import generate, load_csv


def test_a_seed_reproduces_the_data() -> None:
    a, b = generate(500, seed=7), generate(500, seed=7)
    assert np.array_equal(a.speeds, b.speeds) and np.array_equal(a.ts, b.ts) and a.vids == b.vids
    assert not np.array_equal(a.speeds, generate(500, seed=8).speeds)


def test_every_run_records_its_seed() -> None:
    data = generate(10)
    assert isinstance(data.seed, int)
    again = generate(10, seed=data.seed)
    assert np.array_equal(data.speeds, again.speeds)
    assert data.meta()["seed"] == data.seed and data.meta()["n"] == 10


def test_shapes_and_ranges() -> None:
    data = generate(2000, seed=1, m=256, start_ms=1000, span_ms=5000)
    assert len(data) == 2000 and data.speeds.dtype == np.int64
    assert data.speeds.min() >= 0 and data.speeds.max() <= 255
    assert np.all(np.diff(data.ts) >= 0) and data.ts.min() >= 1000 and data.ts.max() < 6000
    assert all(len(v) == 8 and v.startswith(b"V") for v in data.vids)
    records = data.records(5, 8)
    assert [int.from_bytes(r.data, "big") for r in records] == [5, 6, 7]
    assert records[0].speed == data.speeds[5] and records[0].ts == data.ts[5]


def test_the_mixture_has_its_peaks() -> None:
    """Urban near 40, highway just under each limit, congestion near 0."""
    data = generate(50_000, seed=3)
    counts = np.bincount(data.speeds, minlength=256)
    for peak in (40, 77, 97, 117):
        window = counts[peak - 2 : peak + 3].sum()
        trough = counts[peak + 12 : peak + 17].sum() if peak < 117 else counts[140:145].sum()
        assert window > trough  # a local bump
    assert counts[:5].sum() > counts[20:25].sum()  # congestion piles up near 0
    assert counts[160:].sum() < 0.01 * len(data)


def test_skew_concentrates_the_data() -> None:
    flat = generate(20_000, seed=4, skew=0.0)
    skewed = generate(20_000, seed=4, skew=0.9)
    assert flat.params["effective_shares"] == [0.45, 0.35, 0.2]
    assert skewed.params["effective_shares"][0] > 0.7  # urban dominates
    distinct = [len(np.unique(d.speeds)) for d in (flat, skewed)]
    assert distinct[1] < distinct[0]
    assert np.std(skewed.speeds) < np.std(flat.speeds)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"n": -1},
        {"skew": 1.0},
        {"skew": -0.1},
        {"weights": (1, 1)},
        {"limits": ()},
        {"vehicles": 0},
    ],
)
def test_bad_parameters(kwargs: dict[str, object]) -> None:
    args: dict[str, object] = {"n": 10, **kwargs}
    with pytest.raises(ValueError):
        generate(**args)  # type: ignore[arg-type]


def write_csv(path: Path, rows: list[tuple[str, int, float]]) -> None:
    with open(path, "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["vid", "ts", "speed"])
        writer.writerows(rows)


def test_csv_loader(tmp_path: Path) -> None:
    path = tmp_path / "trace.csv"
    write_csv(path, [("CAR2", 2000, 300.0), ("CAR1", 1000, 55.4), ("ABCDEFGH", 1500, -3)])
    data = load_csv(path)
    assert list(data.ts) == [1000, 1500, 2000]  # sorted by ts
    assert list(data.speeds) == [55, 0, 255]  # rounded and clamped
    assert data.vids == [b"CAR1\x00\x00\x00\x00", b"ABCDEFGH", b"CAR2\x00\x00\x00\x00"]
    assert data.seed is None and data.params["generator"] == "csv"


def test_csv_round_trip_of_generated_data(tmp_path: Path) -> None:
    data = generate(100, seed=5)
    path = tmp_path / "gen.csv"
    write_csv(
        path,
        [
            (v.decode(), int(t), int(s))
            for v, t, s in zip(data.vids, data.ts, data.speeds, strict=True)
        ],
    )
    loaded = load_csv(path)
    assert np.array_equal(loaded.speeds, data.speeds) and loaded.vids == data.vids


@pytest.mark.parametrize(
    ("header", "row"),
    [("vid,speed", "A,1"), ("vid,ts,speed", "TOOLONGVID,1,1"), ("vid,ts,speed", ",1,1")],
)
def test_csv_rejects(tmp_path: Path, header: str, row: str) -> None:
    path = tmp_path / "bad.csv"
    path.write_text(f"{header}\n{row}\n")
    with pytest.raises(ValueError):
        load_csv(path)
