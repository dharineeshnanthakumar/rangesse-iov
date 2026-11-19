"""Turns PCS error responses back into the exceptions the in-process PCS raises."""

from __future__ import annotations

import httpx

from rangesse.crypto import IntegrityError
from rangesse.pcs.core import RecordRejected, SnapshotExpired
from rangesse.pcs.state import AlreadyDeleted, UnknownRecord
from rangesse.storage.http import tls_verify


class ServiceError(Exception):
    """An error response with no closer match."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(f"{status}: {detail}")
        self.status = status


def check(response: httpx.Response) -> None:
    if response.is_success:
        return
    try:
        body = response.json()
    except ValueError:
        body = {}
    error = str(body.get("error") or body.get("detail") or "")
    status = response.status_code
    if status == 400:
        raise RecordRejected(str(body.get("detail", error)))
    if status in (401, 403):
        raise PermissionError(error)
    if status == 404:
        raise UnknownRecord
    if status == 409:
        raise AlreadyDeleted
    if status == 502 and error == "integrity":
        raise IntegrityError("the PCS detected modified data on the cloud")
    if status == 503:
        raise SnapshotExpired(error)
    raise ServiceError(status, error)


def client(base_url: str, token: str, timeout: float, verify: str | bool) -> httpx.Client:
    return httpx.Client(
        base_url=base_url,
        headers={"Authorization": f"Bearer {token}"},
        timeout=timeout,
        verify=tls_verify(verify),
    )
