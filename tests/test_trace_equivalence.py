"""SPEC-QUESTION 94: runs that must give the same traces.

- The shared A3 run: one simulation feeding a PCS per (n_min, k_min) gives, for each, exactly
  the traces of a run with that PCS alone.

Both compare every field of every view, raw trace and ground truth, with opaque values
(digests, which HPKE keeps random, and the other identifiers) up to one consistent renaming.
Runs are seeded (test mode), and run index searches one at a time, so a run is reproducible.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from rangesse.config import Config
from rangesse.eval.trace_export import Stream, run_phase2, variant_label, workload_from
from rangesse.sim.simulation import ReplicasDisagree, SimSettings
from tests.equivalence import compare_folders

NK = ((1, 1), (4, 2), (8, 3), (16, 3))


def base_cfg(seed: int) -> Config:
    return Config(test_mode=True, rng_seed=1000 + seed, delta_s=30.0, b_max=64, n_min=4, k_min=2)


def streams(seed: int) -> list[Stream]:
    w = workload_from("realistic_limits", 24, seed, 256)
    return [
        Stream("limits__all_l2", w, "all_l2"),
        Stream("limits__live_only__nopast", w, "live_only", past_windows=False),
    ]


def test_a_seeded_run_is_reproducible(tmp_path: Path) -> None:
    """The ground for every comparison here: the same seeded run twice gives equal traces."""
    cfg = base_cfg(1)
    settings = SimSettings(rows=2, cols=2, vehicles=6, seed=1)
    for name in ("a", "b"):
        run_phase2(tmp_path / name, cfg, settings, 240.0, 16, 1, streams=streams(1))
    assert compare_folders(tmp_path / "a", tmp_path / "b") == []


@pytest.mark.parametrize("seed", [2])
def test_shared_run_equals_separate_runs(tmp_path: Path, seed: int) -> None:
    cfg = base_cfg(seed)
    configs = [dataclasses.replace(cfg, n_min=n, k_min=k) for n, k in NK]
    settings = SimSettings(rows=2, cols=2, vehicles=8, seed=seed)
    ss = streams(seed)
    shared = tmp_path / "shared"
    run_phase2(shared, cfg, settings, 300.0, 20, seed, streams=ss, variants=configs)
    total = len(configs) * len(ss)
    built = 0
    for i, c in enumerate(configs):
        alone = tmp_path / f"alone{i}"
        run_phase2(
            alone, cfg, settings, 300.0, 20, seed, streams=ss, variants=[c],
            slots=(i * len(ss), total),
        )  # fmt: skip
        label = variant_label(c)
        assert compare_folders(shared / label, alone / label) == [], label
        built += len(list((alone / label).rglob("ground_truth.json")))
    assert built == len(configs) * len(ss)


def test_replicas_must_agree_on_ack_statuses(monkeypatch: pytest.MonkeyPatch) -> None:
    """A replica that acks differently stops the run (the fan-out link's check)."""
    from rangesse.pcs.ingest import Ingest
    from rangesse.sim.simulation import Simulation
    from rangesse.storage.memory import MemoryStorage

    cfg = base_cfg(3)
    sim = Simulation(
        cfg,
        SimSettings(rows=2, cols=2, vehicles=4, seed=3),
        replicas=[(dataclasses.replace(cfg, n_min=4, k_min=2), MemoryStorage())],
    )
    real = Ingest.flush
    second = sim.replicas[1].ingest

    def refuse_all(self: Ingest, rsu, body_rsu_id, flush_id, envelopes):  # type: ignore[no-untyped-def]
        acks = real(self, rsu, body_rsu_id, flush_id, envelopes)
        if self is second:  # answer every envelope with a dummy ack instead
            from rangesse.envelope import dummy_ack

            return [dummy_ack(a[:32]) for a in acks]
        return acks

    monkeypatch.setattr(Ingest, "flush", refuse_all)
    with pytest.raises(ReplicasDisagree):
        sim.run(300.0)
    sim.close()


def test_the_comparison_finds_differences(tmp_path: Path) -> None:
    """The comparison is not vacuous: another seed, one changed count, or an identifier
    renamed inconsistently are all reported."""
    import json
    import shutil

    from tests.equivalence import Renaming

    cfg = base_cfg(4)
    settings = SimSettings(rows=2, cols=2, vehicles=6, seed=4)
    run_phase2(tmp_path / "a", cfg, settings, 200.0, 10, 4, streams=streams(4))
    other = dataclasses.replace(settings, seed=5)
    run_phase2(tmp_path / "b", cfg, other, 200.0, 10, 4, streams=streams(4))
    assert compare_folders(tmp_path / "a", tmp_path / "b")
    shutil.copytree(tmp_path / "a", tmp_path / "c")
    view = tmp_path / "c" / "limits__all_l2" / "adversary" / "cloud" / "adversary_view.json"
    data = json.loads(view.read_text())
    q = next(q for q in data["queries"] if q["searches"])
    q["searches"][0]["response_count"] += 1
    view.write_text(json.dumps(data))
    assert any("response_count" in d for d in compare_folders(tmp_path / "a", tmp_path / "c"))
    ren = Renaming()
    assert ren.same("r1", "x1") and ren.same("r1", "x1") and ren.same("r2", "x2")
    assert not ren.same("r1", "x2") and not ren.same("r3", "x1")  # one-to-one
