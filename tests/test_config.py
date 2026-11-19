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
