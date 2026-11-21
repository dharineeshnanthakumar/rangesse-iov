"""Shared helpers for the Phase 2 tests."""

from __future__ import annotations

from pathlib import Path

from rangesse.config import Config
from rangesse.crypto import HpkePrivateKey, SigningKey
from rangesse.pcs.registry import Registry
from rangesse.pcs.state import PCSState
from rangesse.vehicle.client import Vehicle


def vid_of(i: int) -> bytes:
    return b"V" + i.to_bytes(7, "big")


class World:
    """A PCS key pair, a registry, and vehicles registered in it."""

    def __init__(self, tmp_path: Path, cfg: Config | None = None) -> None:
        self.cfg = Config() if cfg is None else cfg
        self.pcs_key = HpkePrivateKey.generate()
        self.state = PCSState(tmp_path / "pcs.sqlite")
        self.registry = Registry(self.state)

    def vehicle(self, i: int, register: bool = True) -> Vehicle:
        key = SigningKey.generate()
        if register:
            self.registry.register_vehicle(vid_of(i), key.public_bytes())
        return Vehicle(vid_of(i), key, self.pcs_key.public_bytes(), self.cfg)

    def close(self) -> None:
        self.state.close()
