"""A Phase 2 PCS for tests: registry, ingest, RSUs and vehicles, with no HTTP.

Flushes go straight to ``Ingest.flush`` as the RSU's registered entry, the way the
/rsu/flush endpoint calls it after checking the token.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from rangesse.config import Config
from rangesse.crypto import HpkePrivateKey, SigningKey
from rangesse.encoding import Op
from rangesse.envelope import AckPlain, AckStatus
from rangesse.pcs.core import PCS
from rangesse.pcs.ingest import Ingest
from rangesse.pcs.registry import Registry, RsuEntry
from rangesse.pcs.state import PCSState
from rangesse.storage.api import DictName, Pair, PayloadItem
from rangesse.storage.memory import MemoryStorage
from rangesse.vehicle.client import Copy, Pending, Vehicle
from tests.p2_helpers import vid_of
from tests.pcs_helpers import KEYS, NOW, Clock, index_tuples

PCS_KEY = HpkePrivateKey(bytes(range(32)))


class RecordingStore(MemoryStorage):
    """Records the names of the storage calls made while ``recording`` is on."""

    def __init__(self) -> None:
        super().__init__()
        self.recording = False
        self.calls: list[str] = []
        self.searched: list[bytes] = []  # index_ids searched, always recorded

    def _note(self, name: str) -> None:
        if self.recording:
            self.calls.append(name)

    def put_payloads(self, items: Sequence[PayloadItem]) -> None:
        self._note("put_payloads")
        super().put_payloads(items)

    def get_payloads(self, rids: Sequence[bytes]) -> list[tuple[bytes, bytes | None]]:
        self._note("get_payloads")
        return super().get_payloads(rids)

    def delete_payloads(self, rids: Sequence[bytes]) -> None:
        self._note("delete_payloads")
        super().delete_payloads(rids)

    def put_dict(self, index_id: bytes, name: DictName, entries: Sequence[Pair]) -> None:
        self._note(f"put_dict:{name}")
        super().put_dict(index_id, name, entries)

    def dump_dict(self, index_id: bytes, name: DictName) -> list[Pair]:
        self._note(f"dump_dict:{name}")
        return super().dump_dict(index_id, name)

    def search(self, index_id: bytes, name: DictName, token: bytes) -> list[bytes]:
        self._note(f"search:{name}")
        self.searched.append(index_id)
        return super().search(index_id, name, token)

    def delete_index(self, index_id: bytes) -> None:
        self._note("delete_index")
        super().delete_index(index_id)


def p2_config(**kw: object) -> Config:
    base: dict[str, object] = {
        "m": 16,
        "h": 4,
        "s": 2,
        "n_min": 4,
        "k_min": 2,
        "b_max": 8,
        "delta_s": 60.0,
        "gap_timeout_s": 600.0,
    }
    return Config(**{**base, **kw})  # type: ignore[arg-type]


class Net:
    """A PCS with ``n_rsus`` RSUs, RSU i in region ``region_of(i)`` (default: i)."""

    def __init__(
        self,
        path: str | Path = ":memory:",
        n_rsus: int = 3,
        store: MemoryStorage | None = None,
        regions: dict[int, int] | None = None,
        **cfg: object,
    ) -> None:
        self.path = path
        self.cfg = p2_config(**cfg)
        self.store = MemoryStorage() if store is None else store
        self.now_ms = NOW
        self.clock = Clock()
        self.flush_count = 0
        self._open()
        self.rsus: dict[int, RsuEntry] = {}
        for i in range(1, n_rsus + 1):
            region = i if regions is None else regions[i]
            self.registry.register_rsu(i, 12.9 + i / 100, 77.5, 300.0, region)
            entry = self.registry.rsu(i)
            assert entry is not None
            self.rsus[i] = entry
        self.keys: dict[bytes, SigningKey] = {}

    def _open(self) -> None:
        self.state = PCSState(self.path)
        self.pcs = PCS(
            self.cfg,
            KEYS,
            self.state,
            self.store,
            clock_ms=lambda: self.now_ms,
            monotonic=self.clock,
        )
        self.registry = Registry(self.state, clock_ms=lambda: self.now_ms)
        self.ingest = Ingest(self.pcs, self.state, self.registry, PCS_KEY)

    def restart(self) -> dict[str, int]:
        """Drop the PCS and open the same database again (a crash and a restart)."""
        self.state.close()
        self._open()
        return self.pcs.recover()

    def vehicle(self, i: int, register: bool = True) -> Vehicle:
        vid = vid_of(i)
        key = self.keys.get(vid) or SigningKey.generate()
        if register and vid not in self.keys:
            self.registry.register_vehicle(vid, key.public_bytes())
        self.keys[vid] = key
        return Vehicle(vid, key, PCS_KEY.public_bytes(), self.cfg, clock=self.clock)

    def flush(
        self, rsu_id: int, wires: Sequence[bytes], flush_id: bytes | None = None
    ) -> list[bytes]:
        if flush_id is None:
            self.flush_count += 1
            flush_id = self.flush_count.to_bytes(16, "big")
        return self.ingest.flush(self.rsus[rsu_id], rsu_id, flush_id, list(wires))

    def send(self, v: Vehicle, p: Pending, rsu_id: int) -> tuple[Copy, AckPlain]:
        """Seal one copy for an RSU, flush it alone, and read its ack."""
        copy = v.seal_copy(p, rsu_id)
        (ack,) = self.flush(rsu_id, [copy.wire])
        return copy, v.accept_ack(p, copy, ack)

    def record(
        self, v: Vehicle, rsu_id: int, speed: int = 5, data: bytes = b"", ts: int | None = None
    ) -> AckPlain:
        return self.send(v, v.record(self.now_ms if ts is None else ts, speed, data), rsu_id)[1]

    def delete(self, v: Vehicle, handle: bytes, rsu_id: int) -> AckPlain:
        return self.send(v, v.delete(handle, self.now_ms), rsu_id)[1]

    # --- Reading state --------------------------------------------------------------

    def alarms(self, kind: str | None = None) -> list[str]:
        return [a.kind for a in self.state.alarms() if kind is None or a.kind == kind]

    def chain_seqs(self, vid: bytes) -> list[int]:
        with self.state.reader() as db:
            rows = db.execute("SELECT seq FROM chain WHERE vid = ? ORDER BY seq", (vid,))
            return [r[0] for r in rows.fetchall()]

    def gaps(self, vid: bytes) -> list[int]:
        with self.state.reader() as db:
            rows = db.execute("SELECT seq FROM gaps WHERE vid = ? ORDER BY seq", (vid,))
            return [r[0] for r in rows.fetchall()]

    def staged(self, region_id: int) -> list[tuple[Op, bytes]]:
        """(op, vid) of a region's staging buffer, oldest first."""
        with self.state.reader() as db:
            rows = db.execute(
                "SELECT op, vid FROM buffer WHERE slot = 'open' AND region_id = ? ORDER BY seq",
                (region_id,),
            ).fetchall()
        return [(Op(r[0]), bytes(r[1])) for r in rows]

    def index_vids(self, index_id: bytes) -> tuple[int, int]:
        """(tuples, distinct vids) of one index on the CS; a tombstone counts as its
        record's vid, read from the directory."""
        tuples = [t for t in index_tuples(self.pcs, self.store, index_id) if t.op is not Op.DUMMY]
        rids = {t.rid for t in tuples}
        entries = self.state.directory_entries(rids)
        assert set(entries) == rids, "every indexed tuple has a directory entry"
        return len({(t.op, t.rid) for t in tuples}), len({entries[r].vid for r in rids})

    def check_invariant(self) -> None:
        """P2 §7.3: every index on the cloud has >= n_min tuples from >= k_min vids."""
        for e in self.state.manifest():
            n, k = self.index_vids(e.meta.index_id)
            assert n == e.meta.n
            assert n >= self.cfg.n_min and k >= self.cfg.k_min, (n, k)


def ack_status(acks: Sequence[AckPlain]) -> list[AckStatus]:
    return [a.status for a in acks]
