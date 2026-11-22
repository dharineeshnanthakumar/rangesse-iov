"""The PCS services: DO and DU endpoints, and local-only admin endpoints (SPEC Section 8).

Run: RANGESSE_KEY_PASSPHRASE=... python -m rangesse.pcs.server --state pcs.sqlite
     --keys master_keys.sealed --cs-url http://127.0.0.1:8001 --cs-token-file cs_token
     --admin-token-file admin_token [--tls-cert cert.pem --tls-key key.pem] [--host 0.0.0.0]

Two listeners: the public one (DO and DU, bearer tokens checked against the ACL on every
request, so a revocation takes effect on the next request) and the admin one, bound to
127.0.0.1, refusing any non-loopback client and requiring the admin token. Without TLS the
public listener binds only a loopback address, unless --insecure is given. Bytes travel as
base64.
"""

import argparse
import os
import sys
import threading
import time
from pathlib import Path
from typing import Annotated, Any, Literal

import httpx
import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from rangesse import config
from rangesse.crypto import (
    HpkePrivateKey,
    IntegrityError,
    MasterKeys,
    hash_token,
    new_token,
    seal_hpke_key,
    seal_master_keys,
    token_matches,
    unseal_hpke_key,
    unseal_master_keys,
)
from rangesse.index import IndexMeta
from rangesse.pcs.core import PCS, DirectIngestDisabled, MergeResult, Record, SnapshotExpired
from rangesse.pcs.fetch_tokens import FetchTokens
from rangesse.pcs.ingest import FlushRejected, Ingest
from rangesse.pcs.query import HttpRsuFetcher, LocationQuery, QueryError, Unreachable
from rangesse.pcs.registry import Registry
from rangesse.pcs.scheduler import Scheduler
from rangesse.pcs.state import ROLE_DO, ROLE_DU, AlreadyDeleted, PCSState, UnknownRecord
from rangesse.serving import (
    InsecureBind,
    add_tls_arguments,
    check_listen,
    listening_socket,
    serve,
    server_config,
)
from rangesse.storage.http import HttpStorage, b64d, b64e

LOOPBACK = {"127.0.0.1", "::1"}
PASSPHRASE_ENV = "RANGESSE_KEY_PASSPHRASE"  # noqa: S105 - the variable name, not a secret


class RecordIn(BaseModel):
    vid: str  # base64, 8 bytes
    ts: int
    speed: int
    data: str = ""  # base64


class InsertMany(BaseModel):
    records: list[RecordIn]


class DeleteIn(BaseModel):
    handle: str  # base64, the handle insert returned


class QueryIn(BaseModel):
    """P2 §10: a location query names lat, lon and r (and optionally fields). Without them it
    is the Phase 1 location-free query, available only with direct_ingest."""

    lo: int
    hi: int
    t1: int | None = None
    t2: int | None = None
    lat: float | None = None
    lon: float | None = None
    r: float | None = None
    fields: list[str] | None = None


class UserIn(BaseModel):
    name: str
    role: Literal["do", "du"]


class VehicleIn(BaseModel):
    vid: str  # base64, 8 bytes
    public_key: str  # base64, raw Ed25519 public key, 32 bytes


class VidIn(BaseModel):
    vid: str  # base64, 8 bytes


class ResetIn(BaseModel):
    vid: str  # base64, 8 bytes
    next_seq: int


class FlushIn(BaseModel):
    """RSU to PCS flush (P2 §10); the format rangesse.rsu.server.HttpPcsLink sends."""

    rsu_id: int
    flush_id: str  # base64, 16 bytes
    envelopes: list[str]  # base64, W_env bytes each


class RsuIn(BaseModel):
    rsu_id: int
    lat: float
    lon: float
    coverage_m: float
    region_id: int
    url: str | None = None  # SPEC-QUESTION 62: where the PCS reads its buffer


def _record(body: RecordIn) -> Record:
    return Record(b64d(body.vid), body.ts, body.speed, b64d(body.data))


def _record_out(record: Record) -> dict[str, Any]:
    return {
        "vid": b64e(record.vid),
        "ts": record.ts,
        "speed": record.speed,
        "data": b64e(record.data),
    }


def _meta_out(meta: IndexMeta | None) -> dict[str, Any] | None:
    if meta is None:
        return None
    return {
        "index_id": meta.index_id.hex(),
        "n": meta.n,
        "m2": meta.m2,
        "min_ts": meta.min_ts,
        "max_ts": meta.max_ts,
    }


def _merge_out(merge: MergeResult) -> dict[str, Any]:
    return {
        "level": merge.level,
        "old": [i.hex() for i in merge.old_ids],
        "new": _meta_out(merge.new),
        "cancelled": merge.cancelled,
        "rekeyed": merge.rekeyed,
    }


def _error(status: int, error: str) -> JSONResponse:
    # Fixed messages only: nothing from a record or a token goes back (Section 11)
    return JSONResponse(status_code=status, content={"error": error})


def _install_error_handlers(app: FastAPI) -> None:
    async def rejected(_: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=400, content={"error": "rejected", "detail": str(exc)})

    async def unknown(_: Request, __: Exception) -> JSONResponse:
        return _error(404, "unknown record")

    async def already(_: Request, __: Exception) -> JSONResponse:
        return _error(409, "already deleted")

    async def integrity(_: Request, __: Exception) -> JSONResponse:
        return _error(502, "integrity")

    async def direct_off(_: Request, __: Exception) -> JSONResponse:
        return _error(403, "direct_ingest is off")

    app.add_exception_handler(DirectIngestDisabled, direct_off)

    async def expired(_: Request, __: Exception) -> JSONResponse:
        return _error(503, "snapshot expired, retry")

    async def cloud(_: Request, __: Exception) -> JSONResponse:
        return _error(502, "cloud unavailable")

    app.add_exception_handler(ValueError, rejected)  # includes RecordRejected
    app.add_exception_handler(UnknownRecord, unknown)
    app.add_exception_handler(AlreadyDeleted, already)
    app.add_exception_handler(IntegrityError, integrity)
    app.add_exception_handler(SnapshotExpired, expired)
    app.add_exception_handler(httpx.HTTPError, cloud)


def create_app(
    pcs: PCS,
    state: PCSState,
    ingest: Ingest | None = None,
    location: LocationQuery | None = None,
) -> FastAPI:
    """The DO and DU endpoints."""
    app = FastAPI(title="rangesse PCS")
    _install_error_handlers(app)

    def caller(authorization: Annotated[str | None, Header()] = None) -> tuple[str, str]:
        scheme, _, token = (authorization or "").partition(" ")
        user = state.user_for(hash_token(token)) if scheme.lower() == "bearer" else None
        if user is None:
            raise HTTPException(status_code=401, detail="not authorized")
        return user

    def as_do(user: Annotated[tuple[str, str], Depends(caller)]) -> str:
        if user[1] != ROLE_DO:
            raise HTTPException(status_code=403, detail="not a data owner")
        return user[0]

    def as_du(user: Annotated[tuple[str, str], Depends(caller)]) -> str:
        # Section 7.4 step 1: authenticate the DU and check the ACL, on every request
        if user[1] != ROLE_DU:
            raise HTTPException(status_code=403, detail="not a data user")
        return user[0]

    @app.get("/health")
    def health() -> dict[str, bool]:
        return {"ok": True}

    @app.post("/do/insert")
    def insert(body: RecordIn, _: Annotated[str, Depends(as_do)]) -> dict[str, str]:
        return {"handle": b64e(pcs.insert_many([_record(body)])[0])}

    @app.post("/do/insert_many")
    def insert_many(body: InsertMany, _: Annotated[str, Depends(as_do)]) -> dict[str, list[str]]:
        handles = pcs.insert_many([_record(r) for r in body.records])
        return {"handles": [b64e(handle) for handle in handles]}

    @app.post("/do/delete")
    def delete(body: DeleteIn, _: Annotated[str, Depends(as_do)]) -> dict[str, bool]:
        pcs.delete(b64d(body.handle))
        return {"ok": True}

    @app.post("/du/query")
    def query(body: QueryIn, _: Annotated[str, Depends(as_du)]) -> dict[str, Any]:
        place = (body.lat, body.lon, body.r)
        if all(v is None for v in place) and body.fields is None:
            if not pcs.config.direct_ingest:  # P2 §10: the Phase 1 query is a baseline only
                raise HTTPException(status_code=400, detail="a query needs lat, lon and r")
            records = pcs.query(body.lo, body.hi, body.t1, body.t2)
            return {"records": [_record_out(r) for r in records]}
        if body.lat is None or body.lon is None or body.r is None:
            raise HTTPException(status_code=400, detail="lat, lon and r go together")
        if location is None:
            raise HTTPException(status_code=501, detail="location queries are not configured")
        try:
            result = location.query(
                body.lo, body.hi, body.t1, body.t2, body.lat, body.lon, body.r, body.fields
            )
        except Unreachable as exc:  # an RSU in range has no address (SPEC-QUESTION 62)
            raise HTTPException(status_code=501, detail=str(exc)) from exc
        except QueryError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "rows": [
                {k: (b64e(v) if isinstance(v, bytes) else v) for k, v in row.items()}
                for row in result.rows
            ],
            "incomplete_rsus": result.incomplete_rsus,
            "as_of": result.as_of,
        }

    registry = Registry(state)

    @app.post("/rsu/flush")
    def flush(
        body: FlushIn, authorization: Annotated[str | None, Header()] = None
    ) -> dict[str, list[str]]:
        """P2 §7.1. The RSU's bearer token fixes the forwarding rsu_id (step 1)."""
        if ingest is None:
            raise HTTPException(status_code=503, detail="ingest is not configured")
        scheme, _, token = (authorization or "").partition(" ")
        rsu = registry.rsu_for_token(token) if scheme.lower() == "bearer" else None
        if rsu is None:
            raise HTTPException(status_code=401, detail="not authorized")
        try:
            envelopes = [b64d(e) for e in body.envelopes]
            acks = ingest.flush(rsu, body.rsu_id, b64d(body.flush_id), envelopes)
        except (FlushRejected, ValueError) as exc:
            raise HTTPException(status_code=400, detail="flush rejected") from exc
        return {"acks": [b64e(a) for a in acks]}

    return app


def create_admin_app(
    pcs: PCS,
    state: PCSState,
    admin_token_hash: str,
    scheduler: Scheduler | None = None,
    ingest: Ingest | None = None,
    fetch_tokens: FetchTokens | None = None,
) -> FastAPI:
    """The admin calls of section 8. Every request must come from a loopback address and
    carry the admin bearer token (section 4); the server keeps only the token's hash."""

    def local_admin(
        request: Request, authorization: Annotated[str | None, Header()] = None
    ) -> None:
        host = request.client.host if request.client is not None else ""
        if host not in LOOPBACK:
            raise HTTPException(status_code=403, detail="admin is local only")
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token_matches(token, admin_token_hash):
            raise HTTPException(status_code=401, detail="not authorized")

    app = FastAPI(title="rangesse PCS admin", dependencies=[Depends(local_admin)])
    _install_error_handlers(app)

    @app.post("/admin/users")
    def add_user(body: UserIn) -> dict[str, str]:
        token = new_token()
        try:
            state.add_user(body.name, body.role, hash_token(token))
        except KeyError as exc:
            raise HTTPException(status_code=409, detail="user exists") from exc
        return {"name": body.name, "role": body.role, "token": token}  # shown once, never stored

    @app.delete("/admin/users/{name}")
    def remove_user(name: str) -> dict[str, bool]:
        if not state.remove_user(name):
            raise HTTPException(status_code=404, detail="no such user")
        return {"ok": True}

    registry = Registry(state)

    @app.post("/admin/vehicles")
    def register_vehicle(body: VehicleIn) -> dict[str, Any]:
        """P2 §10 register_vehicle."""
        try:
            entry = registry.register_vehicle(b64d(body.vid), b64d(body.public_key))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=409, detail="vehicle exists") from exc
        return {"vid": body.vid, "status": entry.status.value}

    @app.post("/admin/vehicles/revoke")
    def revoke_vehicle(body: VidIn) -> dict[str, bool]:
        """P2 §10 revoke_vehicle."""
        if not registry.revoke_vehicle(b64d(body.vid)):
            raise HTTPException(status_code=404, detail="no such vehicle")
        return {"ok": True}

    @app.post("/admin/rsus")
    def register_rsu(body: RsuIn) -> dict[str, Any]:
        """P2 §10 register_rsu. Returns, once, the RSU's flush token (stored only as a hash)
        and the PCS's fetch token for it, which goes into the fetch token file; the RSU is
        configured with its hash (SPEC-QUESTION 67). Without a fetch token file there is
        nowhere to keep that token, so the call answers 501."""
        if fetch_tokens is None:
            raise HTTPException(status_code=501, detail="no --rsu-fetch-token-file configured")
        try:
            tokens = registry.register_rsu(
                body.rsu_id, body.lat, body.lon, body.coverage_m, body.region_id, body.url
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=409, detail="rsu exists") from exc
        fetch_tokens.set(body.rsu_id, tokens.fetch)
        return {"rsu_id": body.rsu_id, "token": tokens.flush, "fetch_token": tokens.fetch}

    @app.post("/admin/force_batch")
    def force_batch() -> dict[str, Any]:
        """Builds every region whose chunk qualifies, now (SPEC-QUESTION 58)."""
        built = pcs.build_all(force=True)
        return {"index": _meta_out(built[0] if built else None), "indexes": len(built)}

    @app.get("/admin/alarms")
    def list_alarms(since: int = 0) -> dict[str, Any]:
        """P2 §10 list_alarms."""
        return {
            "alarms": [
                {
                    "id": a.id,
                    "time": a.time_ms,
                    "kind": a.kind,
                    "vid": None if a.vid is None else b64e(a.vid),
                    "seq": a.seq,
                    "rsu_id": a.rsu_id,
                    "region_id": a.region_id,
                    "detail": a.detail,
                }
                for a in state.alarms(since)
            ]
        }

    @app.post("/admin/vehicles/delete_records")
    def delete_by_vid(body: VidIn) -> dict[str, int]:
        """P2 §10 delete_by_vid: every live record of one vehicle."""
        return {"deleted": pcs.delete_by_vid(b64d(body.vid))}

    @app.post("/admin/vehicles/reset_chain")
    def reset_vehicle_chain(body: ResetIn) -> dict[str, bool]:
        """P2 §10 reset_vehicle_chain (SPEC-QUESTION 46)."""
        if ingest is None:
            raise HTTPException(status_code=503, detail="ingest is not configured")
        try:
            ingest.reset_vehicle_chain(b64d(body.vid), body.next_seq)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"ok": True}

    @app.post("/admin/force_consolidate")
    def force_consolidate() -> dict[str, Any]:
        return {"merges": [_merge_out(m) for m in pcs.consolidate()]}

    @app.post("/admin/collect_garbage")
    def collect_garbage() -> dict[str, int]:
        return {"collected": pcs.collect_garbage()}

    @app.get("/admin/stats")
    def stats() -> dict[str, Any]:
        levels: dict[int, int] = {}
        for entry in state.manifest():
            levels[entry.level] = levels.get(entry.level, 0) + 1
        return {
            **pcs.stats(),
            "levels": {str(level): count for level, count in sorted(levels.items())},
            "scheduler": None if scheduler is None else scheduler.stats(),
        }

    return app


def load_or_create_keys(path: Path, passphrase: bytes) -> MasterKeys:
    """Unseal the master keys, or generate and seal them on first start (Section 4)."""
    if path.exists():
        return unseal_master_keys(path.read_bytes(), passphrase)
    keys = MasterKeys.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(seal_master_keys(keys, passphrase))
    return keys


def load_or_create_hpke_key(path: Path, passphrase: bytes) -> HpkePrivateKey:
    """Unseal the PCS's HPKE private key, or generate and seal it on first start (P2 §4).

    The public key, which vehicles receive out of band, is written next to it as
    ``<path>.pub`` (32 raw bytes, hex).
    """
    if path.exists():
        key = unseal_hpke_key(path.read_bytes(), passphrase)
    else:
        key = HpkePrivateKey.generate()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(seal_hpke_key(key, passphrase))
    path.with_name(path.name + ".pub").write_text(key.public_bytes().hex() + "\n")
    return key


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="rangesse PCS (trusted private cloud)")
    parser.add_argument("--config", help="TOML file; RANGESSE_* variables override it")
    parser.add_argument("--state", required=True, help="SQLite file for the PCS state")
    parser.add_argument("--keys", required=True, help="sealed master-key file (created if absent)")
    parser.add_argument(
        "--hpke-key", help="sealed HPKE private-key file (created if absent; Phase 2 ingest)"
    )
    # SPEC-QUESTION: 67  one fetch token per RSU
    parser.add_argument(
        "--rsu-fetch-token-file",
        help="JSON map rsu_id -> the token the PCS presents to that RSU for fetch_unsent; "
        "register_rsu adds to it (created if missing)",
    )
    parser.add_argument("--rsu-ca-file", help="CA bundle to verify the RSUs' TLS certificates")
    parser.add_argument("--cs-url", required=True)
    parser.add_argument("--cs-token-file", required=True)
    parser.add_argument("--cs-ca-file", help="CA bundle to verify the CS's TLS certificate")
    parser.add_argument("--admin-token-file", required=True, help="file holding the admin token")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--admin-port", type=int, default=8002)
    parser.add_argument("--no-scheduler", action="store_true", help="batches only on demand")
    add_tls_arguments(parser)
    args = parser.parse_args(argv)
    try:  # before anything is opened or created
        check_listen(args.host, args.tls_cert, args.tls_key, args.insecure)
    except InsecureBind as exc:
        sys.exit(str(exc))

    passphrase = os.environ.get(PASSPHRASE_ENV)
    if not passphrase:
        sys.exit(f"{PASSPHRASE_ENV} must be set")
    cfg = config.load(args.config)
    keys = load_or_create_keys(Path(args.keys), passphrase.encode("utf-8"))
    hpke_key = None
    if args.hpke_key:
        hpke_key = load_or_create_hpke_key(Path(args.hpke_key), passphrase.encode("utf-8"))
    state = PCSState(args.state)
    admin_token_hash = hash_token(Path(args.admin_token_file).read_text().strip())
    store = HttpStorage(
        args.cs_url,
        Path(args.cs_token_file).read_text().strip(),
        verify=args.cs_ca_file if args.cs_ca_file else True,
    )
    pcs = PCS(cfg, keys, state, store)
    pcs.recover()
    ingest = None if hpke_key is None else Ingest(pcs, state, Registry(state), hpke_key)
    location = None
    fetcher = None
    fetch_tokens = FetchTokens(args.rsu_fetch_token_file) if args.rsu_fetch_token_file else None
    if hpke_key is not None and fetch_tokens is not None:
        # SPEC-QUESTION: 62  RSU addresses come from the registry
        fetcher = HttpRsuFetcher(
            Registry(state),
            fetch_tokens,
            timeout_s=cfg.fetch_timeout_s,
            verify=args.rsu_ca_file if args.rsu_ca_file else True,
        )
        location = LocationQuery(pcs, state, Registry(state), hpke_key, fetcher)
    extra = [] if ingest is None else [ingest.check_gaps]
    # P2 §7.3: the batching rule is checked every second; it waits for Delta itself
    scheduler = None if args.no_scheduler else Scheduler(pcs, 1.0, extra)

    tls = (args.tls_cert, args.tls_key)
    admin_app = create_admin_app(
        pcs, state, admin_token_hash, scheduler, ingest, fetch_tokens=fetch_tokens
    )
    admin_sock = listening_socket("127.0.0.1", args.admin_port)
    admin = uvicorn.Server(server_config(admin_app, "127.0.0.1", args.admin_port, *tls))
    admin_thread = threading.Thread(
        target=admin.run, kwargs={"sockets": [admin_sock]}, name="rangesse-admin", daemon=True
    )
    try:
        if scheduler is not None:
            scheduler.start()
        admin_thread.start()
        while not admin.started and admin_thread.is_alive():
            time.sleep(0.05)
        serve(create_app(pcs, state, ingest, location), args.host, args.port, *tls)
    finally:
        admin.should_exit = True
        admin_thread.join(10)
        admin_sock.close()
        if scheduler is not None:
            scheduler.stop()
        if location is not None:
            location.close()
        if fetcher is not None:
            fetcher.close()
        pcs.close()
        store.close()
        state.close()


if __name__ == "__main__":
    main()
