"""Shared helpers for the PCS tests: building a PCS and checking the CS against the state."""

from collections.abc import Callable, Sequence
from pathlib import Path

from rangesse import crypto
from rangesse.config import Config
from rangesse.crypto import MasterKeys
from rangesse.dictionary import decrypt_pairs
from rangesse.encoding import IndexTuple, decode_tuple
from rangesse.pcs.core import PCS, Record
from rangesse.pcs.state import OPEN, PCSState, RecordState
from rangesse.storage.api import DictName, Pair, PayloadItem
from rangesse.storage.memory import MemoryStorage

NOW = 1_700_000_000_000
VID = b"VEHICLE1"
KEYS = MasterKeys(b"\x01" * 32, b"\x02" * 32)


class Clock:
    """A monotonic clock a test can move."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class HookStorage(MemoryStorage):
    """A CS where a test can run code as a call arrives (the hook runs once)."""

    def __init__(self) -> None:
        super().__init__()
        self.before: dict[str, Callable[[], None]] = {}

    def _fire(self, call: str) -> None:
        hook = self.before.pop(call, None)
        if hook is not None:
            hook()

    def put_payloads(self, items: Sequence[PayloadItem]) -> None:
        self._fire("put_payloads")
        super().put_payloads(items)

    def get_payloads(self, rids: Sequence[bytes]) -> list[tuple[bytes, bytes | None]]:
        self._fire("get_payloads")
        return super().get_payloads(rids)

    def delete_payloads(self, rids: Sequence[bytes]) -> None:
        self._fire("delete_payloads")
        super().delete_payloads(rids)

    def put_dict(self, index_id: bytes, name: DictName, entries: Sequence[Pair]) -> None:
        self._fire("put_dict")
        super().put_dict(index_id, name, entries)

    def search(self, index_id: bytes, name: DictName, token: bytes) -> list[bytes]:
        self._fire("search")
        return super().search(index_id, name, token)

    def dump_dict(self, index_id: bytes, name: DictName) -> list[Pair]:
        self._fire("dump_dict")
        return super().dump_dict(index_id, name)


def config(**kw: object) -> Config:
    # Phase 1 tests run on the Phase 1 path with no anonymity thresholds (SPEC-QUESTION 48)
    base = {"m": 16, "h": 4, "s": 2, "direct_ingest": True, "n_min": 1, "k_min": 1}
    return Config(**{**base, **kw})  # type: ignore[arg-type]


def make_pcs(
    store: MemoryStorage | None = None,
    path: str | Path = ":memory:",
    clock: Clock | None = None,
    **kw: object,
) -> PCS:
    return PCS(
        config(**kw),
        KEYS,
        PCSState(path),
        MemoryStorage() if store is None else store,
        clock_ms=lambda: NOW,
        monotonic=Clock() if clock is None else clock,
    )


def names(records: Sequence[Record]) -> list[bytes]:
    return sorted(r.data for r in records)


def srid(pcs: PCS, handle: bytes) -> bytes:
    """The storage rid of the record the DO knows by handle (7.1 step 2: they differ)."""
    rid = pcs._state.storage_rid(handle)
    assert rid is not None and rid != handle
    return rid


def cs_indexes(store: MemoryStorage) -> set[bytes]:
    return {index_id for index_id, _ in store._dicts}


def cs_payloads(store: MemoryStorage) -> set[bytes]:
    return set(store._payloads)


def manifest_ids(pcs: PCS) -> set[bytes]:
    return {e.meta.index_id for e in pcs._state.manifest()}


def directory(pcs: PCS) -> dict[bytes, tuple[str, str]]:
    """rid -> (state, location)."""
    rows = pcs._state._conn.execute("SELECT rid, state, location FROM directory").fetchall()
    return {r[0]: (r[1], r[2]) for r in rows}


def index_tuples(pcs: PCS, store: MemoryStorage, index_id: bytes) -> list[IndexTuple]:
    k_enc2 = crypto.index_keys(KEYS.mk_idx, index_id).k_enc2
    return [decode_tuple(b) for b in decrypt_pairs(k_enc2, store.dump_dict(index_id, "I2"))]


def check_cs_matches_state(pcs: PCS, store: MemoryStorage) -> None:
    """The CS holds exactly the manifest's indexes, plus payloads of live and
    DELETE_PENDING records only, and nothing is left half done."""
    assert cs_indexes(store) == manifest_ids(pcs)
    entries = directory(pcs)
    stored = {rid for rid, (_, location) in entries.items() if location != OPEN}
    live = {
        rid
        for rid, (state, location) in entries.items()
        if location != OPEN and state == RecordState.LIVE.value
    }
    assert live <= cs_payloads(store) <= stored
    if not pcs._cfg.immediate_purge:
        assert cs_payloads(store) == stored
    assert pcs._state.pending_indexes() == []
    assert pcs._state.merge_job() is None
    assert pcs.stats()["gc_pending"] == 0
