"""The vehicle's radio link to RSUs over HTTP (P2 §10 submit and get_ack).

Neither call is authenticated. The radio session id stands in for radio-layer identifiers in
simulation (SPEC-QUESTION 51): the caller supplies it per RSU, and it is never derived from
the vid.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping

import httpx

from rangesse.envelope import ACK_WIRE_LEN, DIGEST_LEN, digest

SESSION_HEADER = "X-Radio-Session"


class RadioError(Exception):
    """An RSU refused a submission or answered with something malformed."""


class HttpRadio:
    def __init__(
        self,
        rsu_urls: Mapping[int, str],
        session_for: Callable[[int], str | None] = lambda _rsu: None,
        timeout_s: float = 10.0,
    ) -> None:
        self._urls = dict(rsu_urls)
        self._session_for = session_for
        self._client = httpx.Client(timeout=timeout_s)

    def _headers(self, rsu_id: int) -> dict[str, str]:
        session = self._session_for(rsu_id)
        return {} if session is None else {SESSION_HEADER: session}

    def submit(self, rsu_id: int, wire: bytes) -> bytes:
        r = self._client.post(
            f"{self._urls[rsu_id]}/submit",
            content=wire,
            headers={"Content-Type": "application/octet-stream", **self._headers(rsu_id)},
        )
        if r.status_code != 200 or len(r.content) != DIGEST_LEN:
            raise RadioError(f"submit refused: {r.status_code}")
        if r.content != digest(wire):
            raise RadioError("RSU answered with another digest")
        return r.content

    def get_ack(self, rsu_id: int, env_digest: bytes) -> bytes | None:
        r = self._client.get(
            f"{self._urls[rsu_id]}/ack/{env_digest.hex()}", headers=self._headers(rsu_id)
        )
        if r.status_code == 204:
            return None
        if r.status_code != 200 or len(r.content) != ACK_WIRE_LEN:
            raise RadioError(f"get_ack failed: {r.status_code}")
        return r.content

    def close(self) -> None:
        self._client.close()
