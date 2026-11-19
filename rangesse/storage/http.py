"""StorageAPI client for the CS HTTP server (rangesse.cloud.server).

Bytes travel as standard base64 in JSON. Every call authenticates with the PCS's bearer token
(SPEC-QUESTION 14). An HTTP error is raised as httpx.HTTPStatusError.
"""

from __future__ import annotations

import base64
import binascii
import ssl
from collections.abc import Sequence
from typing import Any

import httpx

from rangesse.storage.api import DictName, Pair, PayloadItem


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    """Strict base64 decode. Raises ValueError on malformed input."""
    try:
        return base64.b64decode(text, validate=True)
    except binascii.Error as exc:
        raise ValueError("malformed base64") from exc


def tls_verify(verify: str | bool) -> ssl.SSLContext | bool:
    """httpx's verify argument: True (system CAs), False, or a CA bundle path made a context."""
    return ssl.create_default_context(cafile=verify) if isinstance(verify, str) else verify


class HttpStorage:
    def __init__(
        self, base_url: str, token: str, timeout: float = 120.0, verify: str | bool = True
    ) -> None:
        """verify: True (system CAs), a CA bundle path, or False (tests only)."""
        self._client = httpx.Client(
            base_url=base_url,
            headers={"Authorization": f"Bearer {token}"},
            timeout=timeout,
            verify=tls_verify(verify),
        )

    def close(self) -> None:
        self._client.close()

    def _post(self, path: str, body: dict[str, Any]) -> Any:
        response = self._client.post(path, json=body)
        response.raise_for_status()
        return response.json()

    def put_payloads(self, items: Sequence[PayloadItem]) -> None:
        self._post("/payloads/put", {"items": [[b64e(rid), b64e(ct)] for rid, ct in items]})

    def get_payloads(self, rids: Sequence[bytes]) -> list[tuple[bytes, bytes | None]]:
        reply = self._post("/payloads/get", {"rids": [b64e(rid) for rid in rids]})
        return [(b64d(rid), None if ct is None else b64d(ct)) for rid, ct in reply["items"]]

    def delete_payloads(self, rids: Sequence[bytes]) -> None:
        self._post("/payloads/delete", {"rids": [b64e(rid) for rid in rids]})

    def put_dict(self, index_id: bytes, name: DictName, entries: Sequence[Pair]) -> None:
        self._post(
            "/dicts/put",
            {
                "index_id": b64e(index_id),
                "name": name,
                "entries": [[b64e(lbl), b64e(value)] for lbl, value in entries],
            },
        )

    def search(self, index_id: bytes, name: DictName, token: bytes) -> list[bytes]:
        reply = self._post(
            "/dicts/search", {"index_id": b64e(index_id), "name": name, "token": b64e(token)}
        )
        return [b64d(value) for value in reply["values"]]

    def dump_dict(self, index_id: bytes, name: DictName) -> list[Pair]:
        reply = self._post("/dicts/dump", {"index_id": b64e(index_id), "name": name})
        return [(b64d(lbl), b64d(value)) for lbl, value in reply["entries"]]

    def delete_index(self, index_id: bytes) -> None:
        self._post("/indexes/delete", {"index_id": b64e(index_id)})
