"""In-memory CS backend, for tests. Wrap it in TracedStorage to get a trace."""

from __future__ import annotations

import threading
from collections.abc import Sequence

from rangesse.storage.api import DictName, Pair, PayloadItem, follow_token


class MemoryStorage:
    def __init__(self, l_lbl: int = 16) -> None:
        self._l_lbl = l_lbl
        self._payloads: dict[bytes, bytes] = {}
        self._dicts: dict[tuple[bytes, DictName], dict[bytes, bytes]] = {}
        self._lock = threading.Lock()

    def put_payloads(self, items: Sequence[PayloadItem]) -> None:
        with self._lock:
            self._payloads.update(items)

    def get_payloads(self, rids: Sequence[bytes]) -> list[tuple[bytes, bytes | None]]:
        with self._lock:
            return [(rid, self._payloads.get(rid)) for rid in rids]

    def delete_payloads(self, rids: Sequence[bytes]) -> None:
        with self._lock:
            for rid in rids:
                self._payloads.pop(rid, None)

    def put_dict(self, index_id: bytes, name: DictName, entries: Sequence[Pair]) -> None:
        with self._lock:
            self._dicts.setdefault((index_id, name), {}).update(entries)

    def search(self, index_id: bytes, name: DictName, token: bytes) -> list[bytes]:
        with self._lock:
            table = self._dicts.get((index_id, name), {})
            return follow_token(table.get, token, self._l_lbl)

    def dump_dict(self, index_id: bytes, name: DictName) -> list[Pair]:
        with self._lock:
            return list(self._dicts.get((index_id, name), {}).items())

    def delete_index(self, index_id: bytes) -> None:
        with self._lock:
            self._dicts.pop((index_id, "I1"), None)
            self._dicts.pop((index_id, "I2"), None)
