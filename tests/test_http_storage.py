"""The StorageAPI over HTTP: the CS server on SQLite, and the client the PCS uses."""

from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

from rangesse import crypto
from rangesse.cloud.server import create_app
from rangesse.crypto import hash_token, new_token
from rangesse.dictionary import build_dictionary, decrypt_list
from rangesse.encoding import IndexTuple, Node, Op, encode_tuple
from rangesse.storage.http import HttpStorage
from rangesse.storage.sqlite import SQLiteStorage
from rangesse.storage.trace import TRACE_FIELDS, TracedStorage, TraceWriter, read_trace
from tests.servers import serving

K_LBL, K_ENC = b"\x11" * 32, b"\x22" * 32
INDEX_ID = b"\x33" * 16
NODE = Node(2, 0)
ENTRIES = [encode_tuple(IndexTuple(Op.INS, bytes([i]) * 16, i, 100 + i)) for i in range(3)]


class Cloud:
    def __init__(self, url: str, token: str, trace: Path) -> None:
        self.url, self.token, self.trace = url, token, trace


@pytest.fixture
def cloud(tmp_path: Path) -> Iterator[Cloud]:
    token = new_token()
    writer = TraceWriter(tmp_path / "trace.jsonl")
    backend = SQLiteStorage(tmp_path / "cloud.sqlite")
    with serving(create_app(TracedStorage(backend, writer), hash_token(token), writer)) as url:
        yield Cloud(url, token, tmp_path / "trace.jsonl")
    writer.close()
    backend.close()


@pytest.fixture
def store(cloud: Cloud) -> Iterator[HttpStorage]:
    client = HttpStorage(cloud.url, cloud.token)
    yield client
    client.close()


def test_payload_calls(store: HttpStorage) -> None:
    blobs = {bytes([i]) * 16: bytes(range(256)) * 4 + bytes([i]) for i in range(3)}
    store.put_payloads(list(blobs.items()))
    missing = b"\xee" * 16
    got = store.get_payloads([*blobs, missing])
    assert got == [*blobs.items(), (missing, None)]  # every byte value survives the trip
    store.delete_payloads([bytes([0]) * 16, missing])
    assert store.get_payloads([bytes([0]) * 16]) == [(bytes([0]) * 16, None)]


def test_dictionary_calls(store: HttpStorage) -> None:
    pairs = build_dictionary({NODE: ENTRIES}, K_LBL, K_ENC, lambda: b"\x00" * 27, x=2)
    store.put_dict(INDEX_ID, "I2", pairs)
    tk = crypto.token(K_LBL, NODE)
    values = store.search(INDEX_ID, "I2", tk)
    assert decrypt_list(K_ENC, tk, values) == [*ENTRIES, b"\x00" * 27]  # counter order
    assert store.search(INDEX_ID, "I2", b"\x00" * 32) == []
    assert store.search(INDEX_ID, "I1", tk) == []
    assert sorted(store.dump_dict(INDEX_ID, "I2")) == sorted(pairs)
    store.delete_index(INDEX_ID)
    assert store.dump_dict(INDEX_ID, "I2") == []


def test_every_call_reaches_the_trace(cloud: Cloud, store: HttpStorage) -> None:
    store.put_payloads([(b"\x01" * 16, b"c")])
    store.get_payloads([b"\x01" * 16])
    store.delete_payloads([b"\x01" * 16])
    store.put_dict(INDEX_ID, "I2", [(b"\x02" * 16, b"v")])
    store.search(INDEX_ID, "I2", b"\x03" * 32)
    store.dump_dict(INDEX_ID, "I2")
    store.delete_index(INDEX_ID)
    records = read_trace(cloud.trace)
    assert [r["call"] for r in records] == [
        "put_payloads",
        "get_payloads",
        "delete_payloads",
        "put_dict",
        "search",
        "dump_dict",
        "delete_index",
    ]
    assert all(tuple(r) == TRACE_FIELDS for r in records)


@pytest.mark.parametrize("header", [None, "Bearer wrong", "Basic abc", "Bearer"])
def test_only_the_pcs_token_is_accepted(cloud: Cloud, header: str | None) -> None:
    headers = {} if header is None else {"Authorization": header}
    response = httpx.post(f"{cloud.url}/payloads/put", json={"items": []}, headers=headers)
    assert response.status_code == 401
    (record,) = read_trace(cloud.trace)  # logged, with nothing from the request in it
    assert record["call"] == "refused" and tuple(record) == TRACE_FIELDS
    assert all(
        record[f] is None for f in ("index_id", "name", "token", "rids", "labels", "missing")
    )


def test_wrong_token_raises_in_the_client(cloud: Cloud) -> None:
    client = HttpStorage(cloud.url, "not-the-token")
    with pytest.raises(httpx.HTTPStatusError):
        client.get_payloads([b"\x01" * 16])
    client.close()


def test_malformed_input_is_a_400(cloud: Cloud) -> None:
    headers = {"Authorization": f"Bearer {cloud.token}"}
    bad = httpx.post(f"{cloud.url}/payloads/get", json={"rids": ["!!"]}, headers=headers)
    assert bad.status_code == 400
    bad_name = httpx.post(
        f"{cloud.url}/dicts/dump", json={"index_id": "AA==", "name": "I3"}, headers=headers
    )
    assert bad_name.status_code == 422
