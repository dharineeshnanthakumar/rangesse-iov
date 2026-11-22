"""Phase 2 over HTTP: RSU to PCS flushes (P2 §7.1), the new admin calls (§10), and the
direct_ingest gate on the Phase 1 DO API."""

from __future__ import annotations

import base64
from pathlib import Path

import httpx

from rangesse.crypto import hash_token, new_token
from rangesse.envelope import AckStatus
from rangesse.pcs.server import create_admin_app, create_app
from rangesse.rsu.node import RsuNode
from rangesse.rsu.server import HttpPcsLink
from rangesse.rsu.state import RsuState
from rangesse.rsu.trace import RsuTrace
from tests.p2_pcs import Net
from tests.pcs_helpers import NOW
from tests.servers import serving


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def test_rsu_flushes_to_the_pcs_over_http(tmp_path: Path) -> None:
    net = Net(tmp_path / "pcs.sqlite", n_rsus=0)
    token = net.registry.register_rsu(4, 12.9, 77.5, 300.0, 4).flush
    other = net.registry.register_rsu(5, 12.9, 77.6, 300.0, 5).flush
    admin_token = new_token()
    admin_h = {"Authorization": f"Bearer {admin_token}"}
    v, stranger = net.vehicle(1), net.vehicle(2, register=False)
    with (
        serving(create_app(net.pcs, net.state, net.ingest)) as pcs_url,
        serving(
            create_admin_app(net.pcs, net.state, hash_token(admin_token), ingest=net.ingest)
        ) as admin_url,
    ):
        link = HttpPcsLink(pcs_url, token)
        node = RsuNode(4, net.cfg, RsuState(tmp_path / "rsu.sqlite"), link, RsuTrace(None))
        p = v.record(NOW, 7, b"over http")
        good = v.seal_copy(p, 4)
        bad = stranger.seal_copy(stranger.record(NOW, 1, b""), 4)
        mismatched = v.seal_copy(v.record(NOW, 2, b""), 5)  # names RSU 5
        for c in (good, bad, mismatched):
            node.submit(c.wire)
        node._next_due = 0  # flush now
        node.tick()
        # Every envelope got exactly one 93-byte ack; only the good one opens
        acks = {c.digest: node.get_ack(c.digest) for c in (good, bad, mismatched)}
        assert all(a is not None and len(a) == 93 for a in acks.values())
        got = v.accept_ack(p, good, acks[good.digest])  # type: ignore[arg-type]
        assert got.status is AckStatus.ACCEPTED
        assert [r.data for r in net.pcs.query(0, 15)] == [b"over http"]

        # Flush authentication and the rsu_id check (SPEC-QUESTION 53)
        body = {"rsu_id": 4, "flush_id": b64(b"\x01" * 16), "envelopes": [b64(good.wire)]}
        assert httpx.post(f"{pcs_url}/rsu/flush", json=body).status_code == 401
        h_other = {"Authorization": f"Bearer {other}"}
        assert httpx.post(f"{pcs_url}/rsu/flush", json=body, headers=h_other).status_code == 400
        h = {"Authorization": f"Bearer {token}"}
        short = {**body, "flush_id": b64(b"\x01")}
        assert httpx.post(f"{pcs_url}/rsu/flush", json=short, headers=h).status_code == 400
        r = httpx.post(f"{pcs_url}/rsu/flush", json=body, headers=h)
        assert r.status_code == 200 and len(r.json()["acks"]) == 1

        # Admin: alarms, reset_vehicle_chain, delete_by_vid
        alarms = httpx.get(f"{admin_url}/admin/alarms", headers=admin_h).json()["alarms"]
        assert [a["kind"] for a in alarms] == ["RSU_MISMATCH"]
        assert alarms[0]["rsu_id"] == 4 and base64.b64decode(alarms[0]["vid"]) == v.vid
        since = alarms[0]["id"]
        reset = {"vid": b64(v.vid), "next_seq": 10}
        assert httpx.post(
            f"{admin_url}/admin/vehicles/reset_chain", json=reset, headers=admin_h
        ).json() == {"ok": True}
        later = httpx.get(f"{admin_url}/admin/alarms?since={since}", headers=admin_h).json()
        assert [a["kind"] for a in later["alarms"]] == ["CHAIN_RESET"]
        bad_reset = {"vid": b64(v.vid), "next_seq": 0}
        assert (
            httpx.post(
                f"{admin_url}/admin/vehicles/reset_chain", json=bad_reset, headers=admin_h
            ).status_code
            == 400
        )
        deleted = httpx.post(
            f"{admin_url}/admin/vehicles/delete_records", json={"vid": b64(v.vid)}, headers=admin_h
        ).json()
        assert deleted == {"deleted": 1} and net.pcs.query(0, 15) == []
        forced = httpx.post(f"{admin_url}/admin/force_batch", headers=admin_h).json()
        assert forced == {"index": None, "indexes": 0}

        # The Phase 1 DO API is off without direct_ingest (P2 §10)
        do_token = new_token()
        net.state.add_user("owner", "do", hash_token(do_token))
        rec = {"vid": b64(b"VEHICLE1"), "ts": NOW, "speed": 1, "data": ""}
        r = httpx.post(
            f"{pcs_url}/do/insert", json=rec, headers={"Authorization": f"Bearer {do_token}"}
        )
        assert r.status_code == 403
        link.close()
    net.state.close()


def test_flush_without_ingest_is_unavailable(tmp_path: Path) -> None:
    net = Net(tmp_path / "pcs.sqlite")
    with serving(create_app(net.pcs, net.state)) as url:
        body = {"rsu_id": 1, "flush_id": b64(bytes(16)), "envelopes": []}
        assert httpx.post(f"{url}/rsu/flush", json=body).status_code == 503
    net.state.close()
