"""SPEC-QUESTION 94: runs that must give the same traces.

- The shared A3 run: one simulation feeding a PCS per (n_min, k_min) gives, for each, exactly
  the traces of a run with that PCS alone.
- Leakage-only mode: the same run with HPKE, Ed25519 and AES-GCM replaced by plaintext
  stand-ins gives the real system's views and ground truth, for 3 seeds x each area type, with
  both fetch policies, the no-past-windows variant and several streams in one run.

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


# --- SPEC-QUESTION 94: leakage-only traces equal the real system's -----------------------------

AREAS = {
    # area type: (simulation, batching) at a small size
    "main": (SimSettings(rows=2, cols=2, vehicles=8), {"delta_s": 30.0, "n_min": 4, "k_min": 2}),
    "sparse": (SimSettings(rows=3, cols=3, vehicles=3), {"delta_s": 10.0, "n_min": 1, "k_min": 1}),
}


def all_streams(seed: int) -> list[Stream]:
    limits = workload_from("realistic_limits", 20, seed, 256)
    uniform = workload_from("uniform", 20, seed + 50, 256)
    return [
        Stream("limits__all_l2", limits, "all_l2"),
        Stream("limits__live_only", limits, "live_only"),
        Stream("limits__live_only__nopast", limits, "live_only", past_windows=False),
        Stream("uniform__all_l2", uniform, "all_l2"),
    ]


@pytest.mark.parametrize("area", sorted(AREAS))
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_leakage_only_equals_the_real_system(tmp_path: Path, seed: int, area: str) -> None:
    import json

    settings, batching = AREAS[area]
    settings = dataclasses.replace(settings, seed=seed)
    cfg = Config(test_mode=True, rng_seed=2000 + seed, b_max=64, **batching)  # type: ignore[arg-type]
    for mode in ("real", "leakage_only"):
        run_phase2(tmp_path / mode, cfg, settings, 300.0, 20, seed, streams=all_streams(seed),
                   mode=mode)  # fmt: skip
    assert (
        compare_folders(tmp_path / "real", tmp_path / "leakage_only", ignore=("trace_mode",)) == []
    )
    for mode in ("real", "leakage_only"):
        truth = tmp_path / mode / "limits__all_l2" / "ground_truth" / "ground_truth.json"
        data = json.loads(truth.read_text())
        assert data["trace_mode"] == mode
        assert data["indexes"] and data["queries"]  # the run built indexes and was queried


def test_leakage_only_is_scoped_and_keeps_failures() -> None:
    from rangesse import crypto

    key, other = bytes(32), bytes([1]) * 32
    nonce, ad, msg = bytes(12), b"ad", b"plaintext"
    real = crypto.aead_encrypt(key, nonce, msg, ad)
    assert not real.startswith(msg) and not crypto.in_leakage_only()
    with crypto.leakage_only():
        stand_in = crypto.aead_encrypt(key, nonce, msg, ad)
        assert stand_in.startswith(msg) and len(stand_in) == len(real)
        assert crypto.aead_decrypt(key, nonce, stand_in, ad) == msg
        for k, n, a in ((other, nonce, ad), (key, bytes([1]) * 12, ad), (key, nonce, b"x")):
            with pytest.raises(crypto.IntegrityError):
                crypto.aead_decrypt(k, n, stand_in, a)
        hpke_key, wrong = crypto.HpkePrivateKey.generate(), crypto.HpkePrivateKey.generate()
        sealed = crypto.hpke_seal(hpke_key.public_bytes(), bytes(1184), b"info")
        assert len(sealed) == 1232 and crypto.hpke_open(hpke_key, sealed, b"info") == bytes(1184)
        with pytest.raises(crypto.HpkeOpenError):
            crypto.hpke_open(wrong, sealed, b"info")
        signer = crypto.SigningKey.generate()
        sig = signer.sign(b"m")
        assert len(sig) == 64 and crypto.ed25519_verify(signer.public_bytes(), sig, b"m")
        assert not crypto.ed25519_verify(signer.public_bytes(), sig, b"n")
        assert not crypto.ed25519_verify(crypto.SigningKey.generate().public_bytes(), sig, b"m")
    assert not crypto.in_leakage_only()  # restored
    assert crypto.aead_encrypt(key, nonce, msg, ad) == real  # AES-GCM again


def test_only_the_trace_generator_enters_leakage_only() -> None:
    """The plaintext stand-ins live in crypto.py alone, and only the attack-trace generator
    switches them on: every other path, deployment included, runs the real primitives."""
    root = Path(__file__).resolve().parent.parent / "rangesse"
    users = {
        str(p.relative_to(root))
        for p in root.rglob("*.py")
        if "leakage_only()" in p.read_text() or "_PLAINTEXT" in p.read_text()
    }
    assert users == {"crypto.py", "eval/trace_export.py"}
    assert "_PLAINTEXT" not in (root / "eval" / "trace_export.py").read_text()


def test_leakage_run_never_reaches_the_real_primitives(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A leakage-only run makes no AES-GCM, HPKE or Ed25519 signing or verifying call (they
    would raise here), and a real run does make them (so the mode switch is what decides)."""
    from rangesse import crypto

    calls = {"n": 0}

    class Refuse:
        def __init__(self, *args: object, **kwargs: object) -> None:
            calls["n"] += 1
            raise AssertionError("a real primitive was used")

    settings, batching = AREAS["main"]
    cfg = Config(test_mode=True, rng_seed=7, b_max=64, **batching)  # type: ignore[arg-type]
    real_private = crypto.Ed25519PrivateKey.from_private_bytes

    class NoSigning:
        """A real Ed25519 key that refuses to sign."""

        def __init__(self, raw: bytes) -> None:
            self._key = real_private(raw)

        def public_key(self) -> object:
            return self._key.public_key()

        def sign(self, message: bytes) -> bytes:
            Refuse()
            return b""

    with monkeypatch.context() as m:
        m.setattr(crypto, "AESGCM", Refuse)
        m.setattr(crypto, "_HPKE_SUITE", Refuse)
        # Registration still checks each vehicle's public key once (key validation, real in
        # both modes); every other use of the public key class is a signature check
        m.setattr(crypto, "check_ed25519_public_key", lambda key: None)
        m.setattr(crypto.Ed25519PublicKey, "from_public_bytes", Refuse)
        m.setattr(crypto.Ed25519PrivateKey, "from_private_bytes", NoSigning)
        run_phase2(tmp_path / "leak", cfg, settings, 120.0, 6, 1, mode="leakage_only")
        assert calls["n"] == 0
        with pytest.raises(AssertionError, match="real primitive"):
            run_phase2(tmp_path / "real", cfg, settings, 120.0, 6, 1, mode="real")
    assert calls["n"] > 0


def test_fetch_shuffles_depend_on_the_instant_only() -> None:
    """Test mode: a fetch_unsent answer's order depends on (seed, RSU, instant): the same at
    the same instant, whatever ran before; different at other instants or RSUs."""
    from rangesse.sim.simulation import ClockSeededRandom

    now = {"t": 10.0}
    a = ClockSeededRandom(5, 1, lambda: now["t"])
    b = ClockSeededRandom(5, 1, lambda: now["t"])
    c = ClockSeededRandom(5, 2, lambda: now["t"])

    def order(r: ClockSeededRandom) -> list[int]:
        x = list(range(20))
        r.shuffle(x)  # type: ignore[arg-type]
        return x

    first = order(a)
    order(a)  # another call in between changes nothing at the same instant
    assert order(a) == first == order(b) and order(c) != first
    now["t"] = 10.5
    assert order(a) != first


# --- The streaming export and the incremental recorder change nothing --------------------------


def _reference_scenario(out: Path) -> None:
    """A shared run (two PCS instances, three streams), long enough for merges and rekeys."""
    cfg = Config(
        test_mode=True, rng_seed=99, delta_s=10.0, b_max=64, n_min=1, k_min=1, rekey_payloads=True
    )
    configs = [cfg, dataclasses.replace(cfg, n_min=4, k_min=2)]
    run_phase2(out, cfg, SimSettings(rows=2, cols=2, vehicles=6, seed=9), 400.0, 16, 9,
               streams=all_streams(9)[:3], variants=configs)  # fmt: skip


@pytest.mark.parametrize("switch", ["STREAMING_EXPORT", "RECORDER_INCREMENTAL"])
def test_fast_paths_equal_their_references(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, switch: str
) -> None:
    import json

    from rangesse.eval import trace_export

    _reference_scenario(tmp_path / "fast")
    monkeypatch.setattr(trace_export, switch, False)
    _reference_scenario(tmp_path / "reference")
    assert compare_folders(tmp_path / "fast", tmp_path / "reference") == []
    truth = json.loads(
        (
            tmp_path / "fast" / "nk1_1" / "limits__all_l2" / "ground_truth" / "ground_truth.json"
        ).read_text()
    )
    causes = {r["cause"] for r in truth["records"]}
    assert causes == {"insert", "rekey"}  # the recorder's rekey path was exercised
    assert any(i["gone"] is not None for i in truth["indexes"])  # and merged-away indexes
    assert not list((tmp_path / "fast").glob(".raw-*"))  # the raw traces were removed


def test_incremental_recorder_sees_deletes_and_clears_its_log() -> None:
    """Both recorders on one simulation, through ingests, merges and deletes (a state change
    with no location change, which runs never make): the same intervals and indexes."""
    from rangesse.eval.trace_export import P2Recorder
    from rangesse.pcs.state import RecordState
    from rangesse.sim.simulation import Simulation

    cfg = Config(test_mode=True, rng_seed=5, delta_s=10.0, b_max=64, n_min=2, k_min=1,
                 rekey_payloads=True)  # fmt: skip
    sim = Simulation(cfg, SimSettings(rows=2, cols=2, vehicles=4, seed=5))
    fast, full = P2Recorder(sim, 0, True), P2Recorder(sim, 0, False)
    for step in range(240):
        sim.step()
        if step in (120, 180):
            with sim.state.reader() as db:
                handles = [
                    bytes(r[0])
                    for r in db.execute(
                        "SELECT handle FROM directory WHERE state = ?", (RecordState.LIVE.value,)
                    )
                ]
            for h in handles[:: max(1, len(handles) // 5)][:5]:
                sim.pcs.delete(h)
        fast.sync()
        full.sync()
        with sim.state.reader() as db:
            assert db.execute("SELECT COUNT(*) FROM temp.recorder_changes").fetchone()[0] == 0
    assert fast.intervals == full.intervals and fast.indexes == full.indexes
    assert any(i["deleted_at"] is not None for i in fast.intervals)
    assert {i["cause"] for i in fast.intervals} == {"insert", "rekey"}
    sim.close()
