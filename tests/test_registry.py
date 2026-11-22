"""Vehicle and RSU registries (P2 §4) and their admin calls (P2 §10)."""

import base64
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

from rangesse import crypto
from rangesse.crypto import SigningKey, new_token
from rangesse.pcs.registry import Registry, RsuEntry, VehicleStatus
from rangesse.pcs.server import create_admin_app, load_or_create_hpke_key
from rangesse.pcs.state import PCSState
from tests.pcs_helpers import make_pcs
from tests.servers import serving


@pytest.fixture
def state(tmp_path: Path) -> Iterator[PCSState]:
    s = PCSState(tmp_path / "pcs.sqlite")
    yield s
    s.close()


def test_vehicle_lifecycle(state: PCSState) -> None:
    reg = Registry(state, clock_ms=lambda: 1234)
    key = SigningKey.generate()
    vid = b"\x01" * 8
    assert reg.vehicle(vid) is None and reg.active_key(vid) is None
    entry = reg.register_vehicle(vid, key.public_bytes())
    assert entry.status is VehicleStatus.ACTIVE and entry.registered_at_ms == 1234
    assert reg.active_key(vid) == key.public_bytes()
    with pytest.raises(KeyError):
        reg.register_vehicle(vid, SigningKey.generate().public_bytes())
    assert reg.revoke_vehicle(vid)
    assert reg.vehicle(vid) == entry._replace(status=VehicleStatus.REVOKED)
    assert reg.active_key(vid) is None
    with pytest.raises(KeyError):  # a revoked vid is never re-registered
        reg.register_vehicle(vid, key.public_bytes())
    assert not reg.revoke_vehicle(b"\x02" * 8)


def test_vehicle_input_checks(state: PCSState) -> None:
    reg = Registry(state)
    good = SigningKey.generate().public_bytes()
    for vid in (b"", b"\x01" * 7, b"\x01" * 9):
        with pytest.raises(ValueError):
            reg.register_vehicle(vid, good)
    for key in (b"", good[:31], good + b"\x00"):
        with pytest.raises(ValueError):
            reg.register_vehicle(b"\x01" * 8, key)


def test_rsu_registry_and_region_map(state: PCSState) -> None:
    reg = Registry(state)
    token = reg.register_rsu(5, 12.97, 77.59, 300.0, 9)
    assert reg.rsu(5) == RsuEntry(5, 12.97, 77.59, 300.0, 9)
    assert reg.region_of(5) == 9  # read from the table, not equal to rsu_id
    assert reg.rsu_for_token(token) == reg.rsu(5)
    assert reg.rsu_for_token(new_token()) is None
    with pytest.raises(KeyError):
        reg.register_rsu(5, 0, 0, 1, 5)
    with pytest.raises(KeyError):
        reg.region_of(6)
    t2 = reg.register_rsu(2, 0.0, 0.0, 300.0, 2)
    assert t2 != token and [r.rsu_id for r in reg.rsus()] == [2, 5]
    # Only the token's hash is stored
    with state.reader() as db:
        stored = [r[0] for r in db.execute("SELECT token_hash FROM rsus")]
    assert token not in stored and crypto.hash_token(token) in stored


@pytest.mark.parametrize(
    "args",
    [
        (-1, 0.0, 0.0, 1.0, 0),
        (2**32, 0.0, 0.0, 1.0, 0),
        (1, 0.0, 0.0, 1.0, -1),
        (1, 0.0, 0.0, 1.0, 2**32),
        (1, 91.0, 0.0, 1.0, 1),
        (1, 0.0, -181.0, 1.0, 1),
        (1, float("nan"), 0.0, 1.0, 1),
        (1, 0.0, 0.0, 0.0, 1),
        (1, 0.0, 0.0, float("inf"), 1),
    ],
)
def test_rsu_input_checks(state: PCSState, args: tuple[int, float, float, float, int]) -> None:
    with pytest.raises(ValueError):
        Registry(state).register_rsu(*args)


def test_rsu_address(state: PCSState) -> None:
    """SPEC-QUESTION 62: register_rsu records where the PCS reads the RSU's buffer."""
    reg = Registry(state)
    reg.register_rsu(1, 1.0, 2.0, 300.0, 1, "https://rsu1.example:8101")
    reg.register_rsu(2, 1.0, 2.0, 300.0, 2)
    assert reg.rsu(1) == RsuEntry(1, 1.0, 2.0, 300.0, 1, "https://rsu1.example:8101")
    assert reg.rsu(2) is not None and reg.rsu(2).url is None  # type: ignore[union-attr]
    for bad in ("rsu1:8101", "ftp://x", ""):
        with pytest.raises(ValueError):
            reg.register_rsu(3, 1.0, 2.0, 300.0, 3, bad)


def test_registries_survive_a_restart(tmp_path: Path) -> None:
    path = tmp_path / "pcs.sqlite"
    s = PCSState(path)
    key = SigningKey.generate()
    Registry(s).register_vehicle(b"\x07" * 8, key.public_bytes())
    token = Registry(s).register_rsu(1, 1.0, 2.0, 300.0, 1)
    s.close()
    s = PCSState(path)
    reg = Registry(s)
    assert reg.active_key(b"\x07" * 8) == key.public_bytes()
    assert reg.rsu_for_token(token) == RsuEntry(1, 1.0, 2.0, 300.0, 1)
    s.close()


def test_hpke_key_file(tmp_path: Path) -> None:
    path = tmp_path / "hpke.sealed"
    key = load_or_create_hpke_key(path, b"pass")
    blob = path.read_bytes()
    assert blob.startswith(b"RSHK1") and key.raw() not in blob
    assert (path.stat().st_mode & 0o777) == 0o600
    pub = tmp_path / "hpke.sealed.pub"
    assert bytes.fromhex(pub.read_text().strip()) == key.public_bytes()
    assert load_or_create_hpke_key(path, b"pass").raw() == key.raw()
    with pytest.raises(crypto.IntegrityError):
        load_or_create_hpke_key(path, b"wrong")


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def test_admin_calls_over_http(tmp_path: Path) -> None:
    state = PCSState(tmp_path / "pcs.sqlite")
    pcs = make_pcs()
    admin_token = new_token()
    h = {"Authorization": f"Bearer {admin_token}"}
    key = SigningKey.generate()
    vid = b"\x09" * 8
    with serving(create_admin_app(pcs, state, crypto.hash_token(admin_token))) as url:
        body = {"vid": _b64(vid), "public_key": _b64(key.public_bytes())}
        r = httpx.post(f"{url}/admin/vehicles", json=body, headers=h)
        assert r.status_code == 200 and r.json()["status"] == "ACTIVE"
        assert httpx.post(f"{url}/admin/vehicles", json=body, headers=h).status_code == 409
        bad = {"vid": _b64(b"\x01"), "public_key": _b64(key.public_bytes())}
        assert httpx.post(f"{url}/admin/vehicles", json=bad, headers=h).status_code == 400
        assert httpx.post(f"{url}/admin/vehicles", json=body).status_code == 401
        rv = httpx.post(f"{url}/admin/vehicles/revoke", json={"vid": _b64(vid)}, headers=h)
        assert rv.status_code == 200
        ghost = {"vid": _b64(b"\x00" * 8)}
        assert httpx.post(f"{url}/admin/vehicles/revoke", json=ghost, headers=h).status_code == 404

        rsu = {"rsu_id": 3, "lat": 1.5, "lon": 2.5, "coverage_m": 300.0, "region_id": 3,
               "url": "http://127.0.0.1:8103"}  # fmt: skip
        r = httpx.post(f"{url}/admin/rsus", json=rsu, headers=h)
        assert r.status_code == 200 and r.json()["rsu_id"] == 3
        token = r.json()["token"]
        assert httpx.post(f"{url}/admin/rsus", json=rsu, headers=h).status_code == 409
        bad_rsu = {**rsu, "rsu_id": 4, "lat": 100.0}
        assert httpx.post(f"{url}/admin/rsus", json=bad_rsu, headers=h).status_code == 400
    reg = Registry(state)
    assert reg.vehicle(vid) is not None and reg.active_key(vid) is None
    assert reg.rsu_for_token(token) == RsuEntry(3, 1.5, 2.5, 300.0, 3, "http://127.0.0.1:8103")
    state.close()
