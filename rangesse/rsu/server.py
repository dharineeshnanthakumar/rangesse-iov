"""The RSU service (P2 §6, §10).

Run: python -m rangesse.rsu.server --rsu-id 1 --state rsu1.sqlite --trace rsu1.jsonl
     --pcs-url http://127.0.0.1:8000 --token-file rsu1_token
     --fetch-token-hash-file rsu1_fetch_token.sha256
     [--port 8101] [--tls-cert cert.pem --tls-key key.pem] [--cs-ca-file ca.pem]

Vehicle side, unauthenticated: POST /submit (the raw W_env-byte envelope; answers the raw
32-byte digest) and GET /ack/{digest hex} (the raw 93-byte ack, or 204 "not yet"). A vehicle
may name its radio session in the X-Radio-Session header (simulation only).
PCS side: POST /fetch_unsent with the PCS's fetch token for this RSU. register_rsu issues one
per RSU; the RSU is configured with its SHA-256 hex only and accepts no other token
(SPEC-QUESTION 54, 67). The RSU sends flushes to the PCS's /rsu/flush with its own token.

Like the PCS, the RSU refuses a non-loopback address without TLS unless --insecure is given.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import secrets
import sys
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Any

import httpx
from fastapi import FastAPI, Header, Request, Response
from fastapi.responses import JSONResponse

from rangesse import config
from rangesse.rsu.node import W_ENV, RsuNode, SizeRejected
from rangesse.rsu.state import DIGEST_LEN, RsuState
from rangesse.rsu.trace import RsuTrace
from rangesse.serving import InsecureBind, add_tls_arguments, check_listen, serve

SESSION_HEADER = "X-Radio-Session"
OCTETS = "application/octet-stream"


def token_hash(token: str) -> str:
    """SHA-256 hex of a bearer token: the same value as rangesse.crypto.hash_token, computed
    here with hashlib so that the RSU never imports the scheme's crypto module."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _bearer_ok(authorization: str | None, expected_hash: str) -> bool:
    scheme, _, token = (authorization or "").partition(" ")
    return scheme.lower() == "bearer" and secrets.compare_digest(token_hash(token), expected_hash)


def read_token_hash(path: Path) -> str:
    """A token hash file: 64 lowercase hex characters (SPEC-QUESTION 67)."""
    value = path.read_text().strip()
    if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError(f"{path} must hold a SHA-256 hex digest")
    return value


def create_app(node: RsuNode, pcs_token_hash: str) -> FastAPI:
    app = FastAPI(title=f"rangesse RSU {node.rsu_id}")

    @app.get("/health")
    def health() -> dict[str, bool]:
        return {"ok": True}

    @app.post("/submit")
    async def submit(
        request: Request,
        x_radio_session: Annotated[str | None, Header()] = None,
    ) -> Response:
        declared = request.headers.get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > W_ENV:
            node.reject_size(int(declared), x_radio_session)  # refused before it is read
            return JSONResponse({"error": "envelope must be W_env bytes"}, status_code=413)
        body = await request.body()
        try:
            digest = node.submit(body, x_radio_session)
        except SizeRejected:
            return JSONResponse({"error": "envelope must be W_env bytes"}, status_code=400)
        return Response(content=digest, media_type=OCTETS)

    @app.get("/ack/{digest_hex}")
    def get_ack(
        digest_hex: str, x_radio_session: Annotated[str | None, Header()] = None
    ) -> Response:
        try:
            digest = bytes.fromhex(digest_hex)
        except ValueError:
            digest = b""
        if len(digest) != DIGEST_LEN:
            return JSONResponse({"error": "bad digest"}, status_code=400)
        ack = node.get_ack(digest, x_radio_session)
        if ack is None:
            return Response(status_code=204)
        return Response(content=ack, media_type=OCTETS)

    @app.post("/fetch_unsent")
    def fetch_unsent(authorization: Annotated[str | None, Header()] = None) -> Response:
        if not _bearer_ok(authorization, pcs_token_hash):
            node.fetch_refused()
            return JSONResponse({"error": "not authorized"}, status_code=401)
        envs = node.fetch_unsent()
        return JSONResponse({"envelopes": [base64.b64encode(e).decode() for e in envs]})

    return app


class HttpPcsLink:
    """RSU to PCS over HTTP: POST {pcs_url}/rsu/flush with the RSU's bearer token."""

    def __init__(
        self, pcs_url: str, token: str, timeout_s: float = 30.0, verify: str | bool = True
    ) -> None:
        self._client = httpx.Client(
            base_url=pcs_url.rstrip("/"),
            headers={"Authorization": f"Bearer {token}"},
            timeout=timeout_s,
            verify=verify,
        )

    def flush(self, rsu_id: int, flush_id: bytes, envelopes: Sequence[bytes]) -> list[bytes]:
        body = {
            "rsu_id": rsu_id,
            "flush_id": base64.b64encode(flush_id).decode(),
            "envelopes": [base64.b64encode(e).decode() for e in envelopes],
        }
        r = self._client.post("/rsu/flush", json=body)
        r.raise_for_status()
        data: dict[str, Any] = r.json()
        return [base64.b64decode(a) for a in data["acks"]]

    def close(self) -> None:
        self._client.close()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="rangesse RSU (untrusted store-and-forward)")
    parser.add_argument("--config", help="TOML file; RANGESSE_* variables override it")
    parser.add_argument("--rsu-id", type=int, required=True)
    parser.add_argument("--state", required=True, help="SQLite file for held envelopes and acks")
    parser.add_argument("--trace", required=True, help="JSON-lines file for the RSU trace")
    parser.add_argument("--pcs-url", required=True)
    parser.add_argument("--token-file", required=True, help="this RSU's token, from register_rsu")
    parser.add_argument(
        "--fetch-token-hash-file",
        required=True,
        help="SHA-256 hex of this RSU's fetch token from register_rsu (the token itself is "
        "never given to the RSU)",
    )
    parser.add_argument("--pcs-ca-file", help="CA bundle to verify the PCS's TLS certificate")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8101)
    add_tls_arguments(parser)
    args = parser.parse_args(argv)
    try:  # before anything is opened or created
        check_listen(args.host, args.tls_cert, args.tls_key, args.insecure)
    except InsecureBind as exc:
        sys.exit(str(exc))

    cfg = config.load(args.config)
    state = RsuState(args.state)
    trace = RsuTrace(args.trace)
    link = HttpPcsLink(
        args.pcs_url,
        Path(args.token_file).read_text().strip(),
        timeout_s=cfg.flush_timeout_s,
        verify=args.pcs_ca_file if args.pcs_ca_file else True,
    )
    node = RsuNode(args.rsu_id, cfg, state, link, trace)
    pcs_hash = read_token_hash(Path(args.fetch_token_hash_file))
    stop = threading.Event()
    loop = threading.Thread(target=node.run, args=(stop,), name="rsu-flush", daemon=True)
    try:
        loop.start()
        serve(create_app(node, pcs_hash), args.host, args.port, args.tls_cert, args.tls_key)
    finally:
        stop.set()
        loop.join(10)
        link.close()
        trace.close()
        state.close()


if __name__ == "__main__":
    main()
