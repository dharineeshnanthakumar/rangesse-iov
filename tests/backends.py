"""Lets the storage tests run against every backend: see each_backend in conftest.py."""

from rangesse.storage.api import StorageAPI
from rangesse.storage.memory import MemoryStorage
from rangesse.storage.sqlite import SQLiteStorage

BACKENDS = ["memory", "sqlite"]

kind = "memory"
opened: list[SQLiteStorage] = []


def new_store() -> StorageAPI:
    if kind == "memory":
        return MemoryStorage()
    store = SQLiteStorage(":memory:")
    opened.append(store)
    return store
