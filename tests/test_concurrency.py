"""Section 12 test 9: queries running while builds, merges, inserts and deletes happen."""

import random
import threading
import time
from collections.abc import Sequence

import pytest

from rangesse.config import I1Mode
from rangesse.pcs.state import AlreadyDeleted, UnknownRecord
from rangesse.storage.api import DictName, Pair
from rangesse.storage.memory import MemoryStorage
from tests.pcs_helpers import NOW, VID, check_cs_matches_state, make_pcs, names


class SlowStorage(MemoryStorage):
    """A CS with a little latency, so that queries overlap builds and merges."""

    def search(self, index_id: bytes, name: DictName, token: bytes) -> list[bytes]:
        time.sleep(0.0005)
        return super().search(index_id, name, token)

    def get_payloads(self, rids: Sequence[bytes]) -> list[tuple[bytes, bytes | None]]:
        time.sleep(0.0005)
        return super().get_payloads(rids)

    def dump_dict(self, index_id: bytes, name: DictName) -> list[Pair]:
        time.sleep(0.001)
        return super().dump_dict(index_id, name)


class Ledger:
    """What the DO has attempted and been told, with the time order a reader can rely on."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.attempted: set[int] = set()  # insert called
        self.acked: dict[int, bytes] = {}  # insert returned: id -> rid
        self.deleting: set[int] = set()  # delete called
        self.deleted: set[int] = set()  # delete returned

    def view(self) -> tuple[set[int], set[int], set[int], set[int]]:
        with self.lock:
            return set(self.attempted), set(self.acked), set(self.deleting), set(self.deleted)


def speed(number: int) -> int:
    return number % 16


@pytest.mark.parametrize("mode", ["local", "remote"])
@pytest.mark.parametrize("rekey", [False, True])
@pytest.mark.parametrize("route", ["all", "scoped"])
def test_queries_during_builds_and_merges_match_the_oracle(
    mode: I1Mode, rekey: bool, route: str
) -> None:
    store = SlowStorage()
    pcs = make_pcs(store, i1_mode=mode, rekey_payloads=rekey, route=route, s=2)
    ledger = Ledger()
    stop = threading.Event()
    errors: list[str] = []
    checked = [0]

    def reader(seed: int) -> None:
        gen = random.Random(seed)
        while not stop.is_set():
            lo = gen.randrange(16)
            hi = gen.randrange(lo, 16)
            _, acked_before, _, deleted_before = ledger.view()
            got = {int.from_bytes(r.data, "big") for r in pcs.query(lo, hi)}
            attempted_after, _, deleting_after, _ = ledger.view()
            in_range = {n for n in attempted_after if lo <= speed(n) <= hi}
            must = {n for n in acked_before if lo <= speed(n) <= hi} - deleting_after
            if not must <= got:
                errors.append(f"[{lo},{hi}] lost {sorted(must - got)}")
            if not got <= in_range:
                errors.append(f"[{lo},{hi}] invented {sorted(got - in_range)}")
            if got & deleted_before:
                errors.append(f"[{lo},{hi}] returned deleted {sorted(got & deleted_before)}")
            checked[0] += 1

    readers = [threading.Thread(target=reader, args=(i,)) for i in range(3)]
    for thread in readers:
        thread.start()
    try:
        gen = random.Random(99)
        number = 0
        for _ in range(12):
            for _ in range(6):
                with ledger.lock:
                    ledger.attempted.add(number)
                rid = pcs.insert(VID, NOW, speed(number), number.to_bytes(2, "big"))
                with ledger.lock:
                    ledger.acked[number] = rid
                number += 1
            with ledger.lock:
                candidates = sorted(set(ledger.acked) - ledger.deleting)
            for victim in gen.sample(candidates, 2):
                with ledger.lock:
                    ledger.deleting.add(victim)
                try:
                    pcs.delete(ledger.acked[victim])  # the rid the DO was given at insert
                except (AlreadyDeleted, UnknownRecord) as exc:
                    errors.append(f"delete of {victim} failed: {type(exc).__name__}")
                with ledger.lock:
                    ledger.deleted.add(victim)
            pcs.build_batch()
            pcs.consolidate()
    finally:
        stop.set()
        for thread in readers:
            thread.join(10)
    assert errors == []
    assert checked[0] > 10  # the readers really ran alongside
    live = sorted(set(ledger.acked) - ledger.deleted)
    assert names(pcs.query(0, 15)) == [n.to_bytes(2, "big") for n in live]
    pcs.collect_garbage()  # cleanup the readers' snapshots held back (QUESTIONS #7)
    check_cs_matches_state(pcs, store)
