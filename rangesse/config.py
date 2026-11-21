"""All protocol parameters (SPEC Section 3, plus the ts bounds of Section 5).

Values come from defaults, then an optional TOML file, then ``RANGESSE_<NAME>``
environment variables (highest precedence).
"""

from __future__ import annotations

import dataclasses
import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Literal, cast, get_args

I1Mode = Literal["local", "remote"]
Route = Literal["all", "scoped"]
FetchPolicy = Literal["all_l2", "live_only"]

ENV_PREFIX = "RANGESSE_"


class ConfigError(ValueError):
    """Raised for an invalid or inconsistent configuration."""


@dataclass(frozen=True)
class Config:
    # Section 3
    m: int = 256  # domain size of the range attribute
    h: int = 8  # TDAG1 height, M = 2^h >= m
    delta_s: float = 60.0  # batch interval Delta, seconds
    b_max: int = 2**20  # maximum tuples per batch
    s: int = 4  # consolidation step
    x: int = 2  # padding base
    p: int = 1024  # fixed payload plaintext size P, bytes
    l_lbl: int = 16  # dictionary label length, bytes
    i1_mode: I1Mode = "local"
    route: Route = "all"
    fetch_policy: FetchPolicy = "all_l2"
    immediate_purge: bool = False
    rekey_payloads: bool = False
    # Section 5: accepted event-time window [now - t_late, now + t_skew]
    t_late_ms: int = 24 * 3600 * 1000
    t_skew_ms: int = 5 * 60 * 1000
    # SPEC-QUESTION: 7  a query snapshot holds back old-index deletion for at most this long
    snapshot_timeout_s: float = 60.0
    # Phase 2, P2 §3. T and n_flush are RSU settings, A is a vehicle setting; the rest are
    # PCS settings. One Config type serves all three parties.
    flush_interval_s: float = 10.0  # T: an RSU flushes every T seconds ...
    n_flush: int = 256  # ... or when n_flush envelopes are waiting
    flush_timeout_s: float = 30.0  # an RSU resends an unacknowledged flush after this long
    n_min: int = 256  # fewest tuples in any index
    k_min: int = 10  # fewest distinct vehicles in any index
    resend_after_s: float = 30.0  # A: a vehicle resends through another RSU after this long
    # SPEC-QUESTION: 57  resends after the first copy; then the record is reported undelivered
    max_resends: int = 3
    fresh_window_s: float | None = None  # L: None means T + A
    gap_timeout_s: float = 600.0  # G: a sequence gap open longer than this raises an alarm
    r_max_m: float = 2000.0  # largest query radius, metres
    fetch_timeout_s: float = 2.0  # how long a query waits for one RSU's fetch_unsent
    ack_retention_s: float = 600.0  # how long an RSU keeps an ack for its vehicle
    # P2 §10: Phase 1 DO insert and location-free query, for baselines only
    direct_ingest: bool = False
    # SPEC-QUESTION: 55  size of the per-region build pool (E8); not named in the spec
    build_workers: int = 1
    # Section 11: logging of tokens / plaintext only with this flag
    debug: bool = False
    # Section 11: a seed may replace the CSPRNG in test builds only
    test_mode: bool = False
    rng_seed: int | None = field(default=None)

    def __post_init__(self) -> None:
        self.validate()

    @property
    def big_m(self) -> int:
        """M = 2^h, the TDAG1 domain."""
        return 1 << self.h

    @property
    def fresh_window(self) -> float:
        """L, in seconds: a query reads RSU buffers if t2 >= now - L (P2 §3)."""
        if self.fresh_window_s is None:
            return self.flush_interval_s + self.resend_after_s
        return self.fresh_window_s

    @property
    def max_data_len(self) -> int:
        """Largest ``data`` field a record may carry (P - 32, Section 5)."""
        return self.p - 32

    def validate(self) -> None:
        if self.h < 1 or self.h > 16:
            raise ConfigError("h must be in [1, 16]")
        if self.m < 1 or self.m > (1 << self.h):
            raise ConfigError("m must satisfy 1 <= m <= 2^h")
        # a is a uint16 and 0xFFFF marks an I1 dummy, so real values stay below it
        if self.m > 0xFFFF:
            raise ConfigError("m must be at most 65535")
        if self.delta_s <= 0:
            raise ConfigError("delta_s must be positive")
        if self.b_max < 1:
            raise ConfigError("b_max must be at least 1")
        if self.s < 2:
            raise ConfigError("s must be at least 2")
        if self.x < 2:
            raise ConfigError("x must be at least 2")
        if self.p <= 32 or self.p > 0xFFFFFFFF:
            raise ConfigError("p must be in (32, 2^32)")
        if self.l_lbl < 12 or self.l_lbl > 32:
            raise ConfigError("l_lbl must be in [12, 32] (nonce is its first 12 bytes)")
        for name, typ in (("i1_mode", I1Mode), ("route", Route), ("fetch_policy", FetchPolicy)):
            if getattr(self, name) not in get_args(typ):
                raise ConfigError(f"{name} must be one of {get_args(typ)}")
        if self.snapshot_timeout_s <= 0:
            raise ConfigError("snapshot_timeout_s must be positive")
        if self.t_late_ms < 0 or self.t_skew_ms < 0:
            raise ConfigError("t_late_ms and t_skew_ms must be non-negative")
        self._validate_phase2()
        if self.rng_seed is not None and not self.test_mode:
            raise ConfigError("rng_seed is refused unless test_mode is set")

    def _validate_phase2(self) -> None:
        for name in (
            "flush_interval_s",
            "flush_timeout_s",
            "resend_after_s",
            "gap_timeout_s",
            "r_max_m",
            "fetch_timeout_s",
            "ack_retention_s",
        ):
            if getattr(self, name) <= 0:
                raise ConfigError(f"{name} must be positive")
        if self.fresh_window_s is not None and self.fresh_window_s < 0:
            raise ConfigError("fresh_window_s must be non-negative")
        if self.max_resends < 0:
            raise ConfigError("max_resends must be non-negative")
        if self.n_flush < 1 or self.n_min < 1 or self.k_min < 1 or self.build_workers < 1:
            raise ConfigError("n_flush, n_min, k_min and build_workers must be at least 1")
        # SPEC-QUESTION: 54
        if self.k_min > self.n_min:
            raise ConfigError("k_min must not exceed n_min")
        if self.b_max < self.n_min:
            raise ConfigError("b_max must be at least n_min")

    def replace(self, **changes: Any) -> Config:
        return dataclasses.replace(self, **changes)


def _parse_env(name: str, raw: str, current: Any) -> Any:
    if name == "rng_seed":
        return None if raw.strip().lower() in ("", "none") else int(raw)
    if name == "fresh_window_s":
        return None if raw.strip().lower() in ("", "none") else float(raw)
    if isinstance(current, bool):
        low = raw.strip().lower()
        if low in ("1", "true", "yes", "on"):
            return True
        if low in ("0", "false", "no", "off"):
            return False
        raise ConfigError(f"{ENV_PREFIX}{name.upper()}: not a boolean: {raw!r}")
    if isinstance(current, int):
        return int(raw)
    if isinstance(current, float):
        return float(raw)
    return raw


def load(path: str | Path | None = None, env: Mapping[str, str] | None = None) -> Config:
    """Build a Config from defaults, an optional TOML file and the environment."""
    values: dict[str, Any] = {}
    known = {f.name for f in fields(Config)}
    if path is not None:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
        section = data.get("rangesse", data)
        if not isinstance(section, dict):
            raise ConfigError("[rangesse] must be a table")
        for key, value in cast(dict[str, Any], section).items():
            if key not in known:
                raise ConfigError(f"unknown config key: {key}")
            values[key] = value
    environ = os.environ if env is None else env
    defaults = Config()
    for name in known:
        raw = environ.get(ENV_PREFIX + name.upper())
        if raw is not None:
            values[name] = _parse_env(name, raw, values.get(name, getattr(defaults, name)))
    return Config(**values)


def phase1(**changes: Any) -> Config:
    """The Phase 1 baseline (P2 §10, SPEC-QUESTION 48): the DO insert and location-free query
    on, and no anonymity thresholds, so a batch is the oldest min(B_max, all) tuples as in P1."""
    return Config(**{"direct_ingest": True, "n_min": 1, "k_min": 1, **changes})
