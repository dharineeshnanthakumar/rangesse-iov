from pathlib import Path

import pytest

from rangesse.config import Config, ConfigError, load


def test_defaults_match_spec_section_3() -> None:
    c = Config()
    assert (c.m, c.h, c.big_m) == (256, 8, 256)
    assert c.delta_s == 60.0 and c.b_max == 2**20 and c.s == 4 and c.x == 2
    assert c.p == 1024 and c.l_lbl == 16 and c.max_data_len == 992
    assert (c.i1_mode, c.route, c.fetch_policy) == ("local", "all", "all_l2")
    assert not c.immediate_purge and not c.rekey_payloads
    assert c.t_late_ms == 86_400_000 and c.t_skew_ms == 300_000
    assert not c.test_mode and c.rng_seed is None and not c.debug
    assert c.snapshot_timeout_s == 60.0


def test_toml_and_env(tmp_path: Path) -> None:
    f = tmp_path / "c.toml"
    f.write_text('[rangesse]\nm = 8\nh = 3\ni1_mode = "remote"\ns = 2\n')
    c = load(f, env={"RANGESSE_ROUTE": "scoped", "RANGESSE_S": "3", "RANGESSE_DEBUG": "true"})
    assert (c.m, c.h, c.i1_mode, c.route, c.s, c.debug) == (8, 3, "remote", "scoped", 3, True)
    assert load(env={}) == Config()


def test_load_rejects_unknown_key(tmp_path: Path) -> None:
    f = tmp_path / "c.toml"
    f.write_text("bogus = 1\n")
    with pytest.raises(ConfigError):
        load(f, env={})


@pytest.mark.parametrize(
    "kw",
    [
        {"m": 300},
        {"h": 0},
        {"x": 1},
        {"s": 1},
        {"l_lbl": 8},
        {"p": 32},
        {"i1_mode": "cloud"},
        {"route": "some"},
        {"fetch_policy": "none"},
        {"rng_seed": 3},
        {"snapshot_timeout_s": 0},
    ],
)
def test_validation(kw: dict[str, object]) -> None:
    with pytest.raises(ConfigError):
        Config(**kw)  # type: ignore[arg-type]


def test_env_seed_needs_test_mode() -> None:
    with pytest.raises(ConfigError):
        load(env={"RANGESSE_RNG_SEED": "1"})
    c = load(env={"RANGESSE_RNG_SEED": "1", "RANGESSE_TEST_MODE": "1"})
    assert c.rng_seed == 1


def test_phase2_defaults_match_p2_section_3() -> None:
    c = Config()
    assert (c.flush_interval_s, c.n_flush, c.flush_timeout_s) == (10.0, 256, 30.0)
    assert (c.n_min, c.k_min, c.resend_after_s) == (256, 10, 30.0)
    assert c.fresh_window_s is None and c.fresh_window == 40.0  # L = T + A
    assert (c.gap_timeout_s, c.r_max_m, c.fetch_timeout_s) == (600.0, 2000.0, 2.0)
    assert c.ack_retention_s == 600.0 and not c.direct_ingest and c.build_workers == 1
    assert c.max_resends == 3
    assert Config(flush_interval_s=5, resend_after_s=7).fresh_window == 12
    assert Config(fresh_window_s=3).fresh_window == 3


def test_phase2_env() -> None:
    c = load(env={"RANGESSE_FRESH_WINDOW_S": "12.5", "RANGESSE_DIRECT_INGEST": "on"})
    assert c.fresh_window_s == 12.5 and c.direct_ingest
    assert load(env={"RANGESSE_FRESH_WINDOW_S": "none"}).fresh_window_s is None


@pytest.mark.parametrize(
    "kw",
    [
        {"k_min": 11, "n_min": 10},  # SPEC-QUESTION 54
        {"b_max": 100, "n_min": 101},
        {"n_min": 0},
        {"k_min": 0},
        {"n_flush": 0},
        {"build_workers": 0},
        {"flush_interval_s": 0},
        {"flush_timeout_s": -1},
        {"resend_after_s": 0},
        {"gap_timeout_s": 0},
        {"r_max_m": 0},
        {"fetch_timeout_s": 0},
        {"ack_retention_s": 0},
        {"max_resends": -1},
        {"fresh_window_s": -1},
    ],
)
def test_phase2_validation(kw: dict[str, object]) -> None:
    with pytest.raises(ConfigError):
        Config(**kw)  # type: ignore[arg-type]
