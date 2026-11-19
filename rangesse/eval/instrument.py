"""Measurement hooks for the benchmarks. Nothing here changes what the PCS or the CS do.

- ``Probe`` wraps a StorageAPI and records, per call, the count, the wall time and the items
  and bytes moved. A probe with ``cs_side=True`` stands for work done at the CS (the backend
  itself); one with ``cs_side=False`` wraps the PCS's HTTP client, so its time is CS work plus
  transfer.
- ``crypto_timer`` times the PCS's cryptographic primitives (PRF, KDF, AEAD). Calls made while
  a CS-side probe is active on the same thread (the CS following a token) are not counted.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, TypeVar

from rangesse import crypto
from rangesse.storage.api import DictName, Pair, PayloadItem, StorageAPI

T = TypeVar("T")
_local = threading.local()


def _in_cs() -> bool:
    return bool(getattr(_local, "cs", False))


@dataclass
class CallStats:
    count: int = 0
    seconds: float = 0.0
    items_in: int = 0  # rids, entries or tokens sent to the CS
    items_out: int = 0  # values, payloads or pairs returned
    bytes_in: int = 0
    bytes_out: int = 0


class Probe:
    def __init__(self, inner: StorageAPI, cs_side: bool) -> None:
        self._inner = inner
        self._cs_side = cs_side
        self._lock = threading.Lock()
        self.calls: dict[str, CallStats] = {}

    def reset(self) -> None:
        with self._lock:
            self.calls = {}

    def seconds(self, *names: str) -> float:
        with self._lock:
            return sum(s.seconds for n, s in self.calls.items() if not names or n in names)

    def stat(self, name: str) -> CallStats:
        with self._lock:
            return self.calls.get(name, CallStats())

    def _run(self, name: str, fn: Callable[[], T]) -> tuple[T, float]:
        previous = _in_cs()
        if self._cs_side:
            _local.cs = True
        start = time.perf_counter()
        try:
            result = fn()
        finally:
            elapsed = time.perf_counter() - start
            _local.cs = previous
        return result, elapsed

    def _add(self, name: str, elapsed: float, **moved: int) -> None:
        with self._lock:
            s = self.calls.setdefault(name, CallStats())
            s.count += 1
            s.seconds += elapsed
            s.items_in += moved.get("items_in", 0)
            s.items_out += moved.get("items_out", 0)
            s.bytes_in += moved.get("bytes_in", 0)
            s.bytes_out += moved.get("bytes_out", 0)

    def put_payloads(self, items: Sequence[PayloadItem]) -> None:
        _, t = self._run("put_payloads", lambda: self._inner.put_payloads(items))
        self._add("put_payloads", t, items_in=len(items), bytes_in=sum(len(c) for _, c in items))

    def get_payloads(self, rids: Sequence[bytes]) -> list[tuple[bytes, bytes | None]]:
        found, t = self._run("get_payloads", lambda: self._inner.get_payloads(rids))
        blobs = [c for _, c in found if c is not None]
        self._add(
            "get_payloads",
            t,
            items_in=len(rids),
            items_out=len(blobs),
            bytes_out=sum(len(c) for c in blobs),
        )
        return found

    def delete_payloads(self, rids: Sequence[bytes]) -> None:
        _, t = self._run("delete_payloads", lambda: self._inner.delete_payloads(rids))
        self._add("delete_payloads", t, items_in=len(rids))

    def put_dict(self, index_id: bytes, name: DictName, entries: Sequence[Pair]) -> None:
        _, t = self._run("put_dict", lambda: self._inner.put_dict(index_id, name, entries))
        size = sum(len(lbl) + len(v) for lbl, v in entries)
        self._add("put_dict", t, items_in=len(entries), bytes_in=size)

    def search(self, index_id: bytes, name: DictName, token: bytes) -> list[bytes]:
        values, t = self._run("search", lambda: self._inner.search(index_id, name, token))
        self._add("search", t, items_in=1, items_out=len(values), bytes_out=sum(map(len, values)))
        return values

    def dump_dict(self, index_id: bytes, name: DictName) -> list[Pair]:
        pairs, t = self._run("dump_dict", lambda: self._inner.dump_dict(index_id, name))
        size = sum(len(lbl) + len(v) for lbl, v in pairs)
        self._add("dump_dict", t, items_out=len(pairs), bytes_out=size)
        return pairs

    def delete_index(self, index_id: bytes) -> None:
        _, t = self._run("delete_index", lambda: self._inner.delete_index(index_id))
        self._add("delete_index", t)


class CryptoClock:
    """Seconds spent in the PCS's primitives, summed over threads."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.seconds = 0.0
        self.calls = 0

    def reset(self) -> None:
        with self._lock:
            self.seconds, self.calls = 0.0, 0

    def add(self, elapsed: float) -> None:
        with self._lock:
            self.seconds += elapsed
            self.calls += 1


_PRIMITIVES = ("prf", "kdf", "aead_encrypt", "aead_decrypt")


@contextmanager
def crypto_timer() -> Iterator[CryptoClock]:
    """Patch the primitives in rangesse.crypto for the duration. Higher-level functions call
    them through the module, so token, label, dictionary and payload work are all counted."""
    clock = CryptoClock()
    originals = {name: getattr(crypto, name) for name in _PRIMITIVES}

    def timed(fn: Callable[..., Any]) -> Callable[..., Any]:
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if _in_cs():
                return fn(*args, **kwargs)
            start = time.perf_counter()
            try:
                return fn(*args, **kwargs)
            finally:
                clock.add(time.perf_counter() - start)

        return wrapper

    for name, fn in originals.items():
        setattr(crypto, name, timed(fn))
    try:
        yield clock
    finally:
        for name, fn in originals.items():
            setattr(crypto, name, fn)
