from pathlib import Path

import pytest

from rangesse import crypto
from rangesse.dictionary import build_dictionary
from rangesse.encoding import IndexTuple, Node, Op, encode_tuple
from rangesse.storage.api import StorageAPI
from rangesse.storage.trace import (
    SIZE_FIELDS,
    TRACE_FIELDS,
    TracedStorage,
    TraceWriter,
    read_trace,
)
from tests.backends import new_store

pytestmark = pytest.mark.usefixtures("each_backend")

K_LBL, K_ENC = b"\x11" * 32, b"\x22" * 32
INDEX_ID = b"\x33" * 16
NODE = Node(1, 0)
RID1, RID2 = b"\x01" * 16, b"\x02" * 16
ENTRIES = [encode_tuple(IndexTuple(Op.INS, bytes([i]) * 16, 5, 100)) for i in range(2)]
PAIRS = build_dictionary({NODE: ENTRIES}, K_LBL, K_ENC, lambda: b"", x=2)
TOKEN = crypto.token(K_LBL, NODE)


def run_all_calls(store: StorageAPI) -> None:
    store.put_payloads([(RID1, b"c" * 1052)])
    store.put_dict(INDEX_ID, "I2", PAIRS)
    store.search(INDEX_ID, "I2", TOKEN)
    store.get_payloads([RID1, RID2])
    store.dump_dict(INDEX_ID, "I2")
    store.delete_payloads([RID1])
    store.delete_index(INDEX_ID)


@pytest.fixture
def traced(tmp_path: Path) -> list[dict[str, object]]:
    path = tmp_path / "trace.jsonl"
    writer = TraceWriter(path, clock=lambda: 12.5)
    run_all_calls(TracedStorage(new_store(), writer))
    writer.close()
    return read_trace(path)


def by_call(records: list[dict[str, object]], call: str) -> dict[str, object]:
    return next(r for r in records if r["call"] == call)


def test_every_call_is_logged_with_fixed_fields(traced: list[dict[str, object]]) -> None:
    assert [r["call"] for r in traced] == [
        "put_payloads",
        "put_dict",
        "search",
        "get_payloads",
        "dump_dict",
        "delete_payloads",
        "delete_index",
    ]
    for record in traced:
        assert tuple(record) == TRACE_FIELDS
        assert record["time"] == 12.5
        assert isinstance(record["sizes"], dict)
        assert tuple(record["sizes"]) == SIZE_FIELDS


def test_requests_are_logged(traced: list[dict[str, object]]) -> None:
    upload = by_call(traced, "put_payloads")
    assert upload["rids"] == [RID1.hex()]
    assert upload["sizes"] == {
        "req_count": 1,
        "req_bytes": 16 + 1052,
        "resp_count": 0,
        "resp_bytes": 0,
        "missing_count": 0,
    }
    put_dict = by_call(traced, "put_dict")
    assert put_dict["index_id"] == INDEX_ID.hex() and put_dict["name"] == "I2"
    assert put_dict["labels"] == [lbl.hex() for lbl, _ in PAIRS]  # in upload order
    assert put_dict["sizes"]["req_count"] == 2  # type: ignore[index]
    assert put_dict["sizes"]["req_bytes"] == 2 * 59  # type: ignore[index]
    assert by_call(traced, "delete_payloads")["rids"] == [RID1.hex()]
    assert by_call(traced, "delete_index")["index_id"] == INDEX_ID.hex()


def test_search_response_is_logged(traced: list[dict[str, object]]) -> None:
    search = by_call(traced, "search")
    assert search["token"] == TOKEN.hex()
    assert search["index_id"] == INDEX_ID.hex() and search["name"] == "I2"
    assert search["sizes"] == {
        "req_count": 1,
        "req_bytes": 32,
        "resp_count": 2,
        "resp_bytes": 2 * 43,
        "missing_count": 0,
    }


def test_missing_rids_are_logged(traced: list[dict[str, object]]) -> None:
    fetch = by_call(traced, "get_payloads")
    assert fetch["rids"] == [RID1.hex(), RID2.hex()]
    assert fetch["missing"] == [RID2.hex()]
    assert fetch["sizes"] == {
        "req_count": 2,
        "req_bytes": 32,
        "resp_count": 1,
        "resp_bytes": 1052,
        "missing_count": 1,
    }


def test_dump_response_is_logged(traced: list[dict[str, object]]) -> None:
    dump = by_call(traced, "dump_dict")
    assert sorted(dump["labels"]) == sorted(lbl.hex() for lbl, _ in PAIRS)  # type: ignore[type-var,arg-type]
    assert dump["sizes"]["resp_count"] == 2  # type: ignore[index]
    assert dump["sizes"]["resp_bytes"] == 2 * 59  # type: ignore[index]


def test_trace_holds_no_keys_ciphertext_or_plaintext(tmp_path: Path) -> None:
    path = tmp_path / "trace.jsonl"
    writer = TraceWriter(path)
    run_all_calls(TracedStorage(new_store(), writer))
    writer.close()
    text = path.read_text()
    for secret in [K_LBL, K_ENC, *ENTRIES, *(value for _, value in PAIRS)]:
        assert secret.hex() not in text


def test_wrapper_returns_backend_results(tmp_path: Path) -> None:
    writer = TraceWriter(tmp_path / "trace.jsonl")
    store = TracedStorage(new_store(), writer)
    store.put_payloads([(RID1, b"one")])
    store.put_dict(INDEX_ID, "I2", PAIRS)
    assert store.get_payloads([RID1, RID2]) == [(RID1, b"one"), (RID2, None)]
    assert len(store.search(INDEX_ID, "I2", TOKEN)) == 2
    assert sorted(store.dump_dict(INDEX_ID, "I2")) == sorted(PAIRS)
    writer.close()


def test_trace_appends_across_writers(tmp_path: Path) -> None:
    path = tmp_path / "trace.jsonl"
    for _ in range(2):
        writer = TraceWriter(path)
        TracedStorage(new_store(), writer).delete_index(INDEX_ID)
        writer.close()
    assert len(read_trace(path)) == 2
