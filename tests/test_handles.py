"""Spec 7.1 step 2 and section 11: a handle is drawn independently of the storage rid and
never reaches the CS, in anything it stores or anything it traces."""

import base64
from pathlib import Path

import pytest

from rangesse.config import FetchPolicy, I1Mode
from rangesse.pcs.core import Record
from rangesse.storage.trace import TracedStorage, TraceWriter
from tests.pcs_helpers import NOW, VID, HookStorage, make_pcs, names


def stored_bytes(store: HookStorage) -> bytes:
    """Everything the CS holds: payload rids and ciphertexts, index ids, labels, values."""
    parts: list[bytes] = []
    for rid, blob in store._payloads.items():
        parts += [rid, blob]
    for (index_id, name), table in store._dicts.items():
        parts += [index_id, name.encode()]
        for label, value in table.items():
            parts += [label, value]
    return b"\x00".join(parts)


@pytest.mark.parametrize("mode", ["local", "remote"])
@pytest.mark.parametrize("rekey", [False, True])
@pytest.mark.parametrize("purge", [False, True])
@pytest.mark.parametrize("policy", ["all_l2", "live_only"])
def test_no_handle_ever_reaches_the_cs(
    tmp_path: Path, mode: I1Mode, rekey: bool, purge: bool, policy: FetchPolicy
) -> None:
    store = HookStorage()
    writer = TraceWriter(tmp_path / "trace.jsonl")
    cfg = {"i1_mode": mode, "rekey_payloads": rekey, "immediate_purge": purge}
    pcs = make_pcs(TracedStorage(store, writer), tmp_path / "pcs.db", fetch_policy=policy, **cfg)  # type: ignore[arg-type]
    handles: list[bytes] = []
    live: set[bytes] = set()

    def insert(count: int) -> list[bytes]:
        new = pcs.insert_many(
            [Record(VID, NOW, (len(handles) + i) % 16, b"") for i in range(count)]
        )
        handles.extend(new)
        live.update(new)
        return new

    for _ in range(3):
        batch = insert(12)
        pcs.delete(batch[0])  # still in the open buffer
        live.discard(batch[0])
        closing = batch[1]
        store.before["put_dict"] = lambda h=closing: pcs.delete(h)  # deleted while closing
        live.discard(closing)
        pcs.build_batch()
        pcs.delete(batch[2])  # indexed
        live.discard(batch[2])
        for lo, hi in [(0, 15), (3, 7), (9, 9)]:
            pcs.query(lo, hi)
        pcs.build_batch()
        pcs.consolidate()
    pcs.collect_garbage()
    pcs._state.close()
    pcs = make_pcs(TracedStorage(store, writer), tmp_path / "pcs.db", fetch_policy=policy, **cfg)  # type: ignore[arg-type]
    pcs.recover()
    assert len(pcs.query(0, 15)) == len(live)
    writer.close()

    rids = {pcs._state.storage_rid(h) for h in live}
    assert None not in rids and not rids & set(handles)  # drawn independently
    on_cs = stored_bytes(store)
    trace = (tmp_path / "trace.jsonl").read_text()
    assert rids and all(rid in on_cs for rid in rids)  # the check does find storage rids...
    for handle in handles:  # ...and finds no handle, in any form
        assert handle not in on_cs
        assert handle.hex() not in trace
        assert base64.b64encode(handle).decode() not in trace
        assert handle.decode("latin-1") not in trace


def test_handles_and_storage_rids_are_random_and_distinct() -> None:
    pcs = make_pcs()
    handles = pcs.insert_many([Record(VID, NOW, 1, b"") for _ in range(200)])
    rids = [pcs._state.storage_rid(h) for h in handles]
    assert len(set(handles)) == 200 and len(set(rids)) == 200
    assert not set(handles) & set(rids)
    pcs.delete(handles[0])
    assert pcs._state.storage_rid(handles[0]) is None
    assert names(pcs.query(0, 15)) == [b""] * 199
