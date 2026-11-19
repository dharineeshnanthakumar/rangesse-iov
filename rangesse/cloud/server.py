"""The CS: the StorageAPI over HTTP, on the SQLite backend, writing the trace (SPEC Section 8).

Run: python -m rangesse.cloud.server --db cloud.sqlite --trace trace.jsonl --token-file cs_token
     [--tls-cert cert.pem --tls-key key.pem] [--host 0.0.0.0]
Without TLS it binds only a loopback address, unless --insecure is given (spec section 4).
Only the PCS writes to the CS: every call needs the PCS's bearer token, of which the server
keeps only the hash (SPEC-QUESTION 14).
"""

import argparse
import sys
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from rangesse.crypto import hash_token, token_matches
from rangesse.serving import InsecureBind, add_tls_arguments, check_listen, serve
from rangesse.storage.api import DictName, StorageAPI
from rangesse.storage.http import b64d, b64e
from rangesse.storage.sqlite import SQLiteStorage
from rangesse.storage.trace import TracedStorage, TraceWriter


class PutPayloads(BaseModel):
    items: list[tuple[str, str]]


class Rids(BaseModel):
    rids: list[str]


class PutDict(BaseModel):
    index_id: str
    name: DictName
    entries: list[tuple[str, str]]


class Search(BaseModel):
    index_id: str
    name: DictName
    token: str


class DictRef(BaseModel):
    index_id: str
    name: DictName


class IndexRef(BaseModel):
    index_id: str


def create_app(store: StorageAPI, token_hash: str, trace: TraceWriter | None = None) -> FastAPI:
    """store is normally TracedStorage over SQLiteStorage, so every call reaches the trace.

    A refused request (no valid PCS token) is logged to trace as a "refused" call with no
    other data: it is not protocol traffic, but the CS did receive it.
    """

    def authorize(authorization: Annotated[str | None, Header()] = None) -> None:
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token_matches(token, token_hash):
            if trace is not None:
                trace.log("refused", trace.clock())
            raise HTTPException(status_code=401, detail="not authorized")

    app = FastAPI(title="rangesse CS", dependencies=[Depends(authorize)])

    async def bad_request(_: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    app.add_exception_handler(ValueError, bad_request)

    @app.post("/payloads/put")
    def put_payloads(body: PutPayloads) -> dict[str, bool]:
        store.put_payloads([(b64d(rid), b64d(ct)) for rid, ct in body.items])
        return {"ok": True}

    @app.post("/payloads/get")
    def get_payloads(body: Rids) -> dict[str, list[tuple[str, str | None]]]:
        found = store.get_payloads([b64d(rid) for rid in body.rids])
        return {"items": [(b64e(rid), None if ct is None else b64e(ct)) for rid, ct in found]}

    @app.post("/payloads/delete")
    def delete_payloads(body: Rids) -> dict[str, bool]:
        store.delete_payloads([b64d(rid) for rid in body.rids])
        return {"ok": True}

    @app.post("/dicts/put")
    def put_dict(body: PutDict) -> dict[str, bool]:
        entries = [(b64d(lbl), b64d(value)) for lbl, value in body.entries]
        store.put_dict(b64d(body.index_id), body.name, entries)
        return {"ok": True}

    @app.post("/dicts/search")
    def search(body: Search) -> dict[str, list[str]]:
        values = store.search(b64d(body.index_id), body.name, b64d(body.token))
        return {"values": [b64e(value) for value in values]}

    @app.post("/dicts/dump")
    def dump_dict(body: DictRef) -> dict[str, list[tuple[str, str]]]:
        pairs = store.dump_dict(b64d(body.index_id), body.name)
        return {"entries": [(b64e(lbl), b64e(value)) for lbl, value in pairs]}

    @app.post("/indexes/delete")
    def delete_index(body: IndexRef) -> dict[str, bool]:
        store.delete_index(b64d(body.index_id))
        return {"ok": True}

    return app


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="rangesse CS (honest-but-curious storage)")
    parser.add_argument("--db", required=True, help="SQLite file for stored ciphertext")
    parser.add_argument("--trace", required=True, help="append-only trace (JSON lines)")
    parser.add_argument("--token-file", required=True, help="file holding the PCS's token")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8001)
    add_tls_arguments(parser)
    args = parser.parse_args(argv)
    try:  # before anything is opened or created
        check_listen(args.host, args.tls_cert, args.tls_key, args.insecure)
    except InsecureBind as exc:
        sys.exit(str(exc))

    token_hash = hash_token(Path(args.token_file).read_text().strip())
    backend = SQLiteStorage(args.db)
    writer = TraceWriter(args.trace)
    try:
        app = create_app(TracedStorage(backend, writer), token_hash, writer)
        serve(app, args.host, args.port, args.tls_cert, args.tls_key)
    finally:
        writer.close()
        backend.close()


if __name__ == "__main__":
    main()
