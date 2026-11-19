"""Spec section 4, transport: TLS 1.3 when a certificate is given; plain HTTP only on loopback
unless --insecure."""

import datetime
import ipaddress
import ssl
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from rangesse.clients.do_client import DOClient
from rangesse.clients.du_client import DUClient
from rangesse.cloud import server as cloud_server
from rangesse.config import Config
from rangesse.crypto import hash_token, new_token
from rangesse.pcs import server as pcs_server
from rangesse.pcs.core import PCS
from rangesse.pcs.state import PCSState
from rangesse.serving import InsecureBind, check_bind, check_listen, is_loopback, server_config
from rangesse.storage.http import HttpStorage
from rangesse.storage.memory import MemoryStorage
from tests.pcs_helpers import KEYS, NOW, VID
from tests.servers import serving


@pytest.fixture(scope="module")
def cert(tmp_path_factory: pytest.TempPathFactory) -> tuple[str, str]:
    """A self-signed certificate for 127.0.0.1 and localhost: (cert path, key path)."""
    folder = tmp_path_factory.mktemp("tls")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rangesse test")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = folder / "cert.pem", folder / "key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path)


@pytest.fixture
def tls_cloud(cert: tuple[str, str]) -> Iterator[tuple[str, str]]:
    """A CS over TLS: (https URL, PCS token)."""
    token = new_token()
    app = cloud_server.create_app(MemoryStorage(), hash_token(token))
    with serving(app, *cert) as url:
        yield url, token


# --- Binding rules ------------------------------------------------------------


@pytest.mark.parametrize(
    ("host", "loopback"),
    [
        ("127.0.0.1", True),
        ("127.5.6.7", True),
        ("::1", True),
        ("localhost", True),
        ("0.0.0.0", False),
        ("::", False),
        ("192.168.1.10", False),
        ("example.org", False),
    ],
)
def test_loopback_detection(host: str, loopback: bool) -> None:
    assert is_loopback(host) is loopback


def test_plain_http_only_on_loopback_unless_insecure() -> None:
    check_bind("127.0.0.1", tls=False, insecure=False)
    check_bind("0.0.0.0", tls=True, insecure=False)
    check_bind("0.0.0.0", tls=False, insecure=True)
    with pytest.raises(InsecureBind):
        check_bind("0.0.0.0", tls=False, insecure=False)
    with pytest.raises(InsecureBind):
        check_bind("example.org", tls=False, insecure=False)


def test_certificate_and_key_come_together() -> None:
    check_listen("0.0.0.0", "c.pem", "k.pem", insecure=False)
    for cert_file, key_file in [("c.pem", None), (None, "k.pem")]:
        with pytest.raises(InsecureBind):
            check_listen("127.0.0.1", cert_file, key_file, insecure=False)
    with pytest.raises(ValueError):
        server_config(cloud_server.create_app(MemoryStorage(), "x"), "127.0.0.1", 0, "c.pem")


def never_serve(*_: object, **__: object) -> None:
    raise AssertionError("the server would have started listening")


def test_cs_main_refuses_a_public_address_without_tls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cloud_server, "serve", never_serve)  # if the check failed
    token = tmp_path / "token"
    token.write_text(new_token())
    db, trace = tmp_path / "cloud.sqlite", tmp_path / "trace.jsonl"
    with pytest.raises(SystemExit, match="refusing to serve plain HTTP"):
        cloud_server.main(
            [
                "--db",
                str(db),
                "--trace",
                str(trace),
                "--token-file",
                str(token),
                "--host",
                "0.0.0.0",
            ]
        )
    with pytest.raises(SystemExit, match="both --tls-cert and --tls-key"):
        cloud_server.main(
            ["--db", str(db), "--trace", str(trace), "--token-file", str(token), "--tls-cert", "c"]
        )
    assert not db.exists() and not trace.exists()  # refused before anything was created


def test_pcs_main_refuses_a_public_address_without_tls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(pcs_server.PASSPHRASE_ENV, "pass")
    monkeypatch.setattr(pcs_server, "serve", never_serve)  # if the check failed
    monkeypatch.setattr(pcs_server, "listening_socket", never_serve)
    token = tmp_path / "token"
    token.write_text(new_token())
    state, keys = tmp_path / "pcs.sqlite", tmp_path / "keys.sealed"
    args = [
        "--state", str(state), "--keys", str(keys), "--cs-url", "http://127.0.0.1:1",
        "--cs-token-file", str(token), "--admin-token-file", str(token), "--host", "0.0.0.0",
    ]  # fmt: skip
    with pytest.raises(SystemExit, match="refusing to serve plain HTTP"):
        pcs_server.main(args)
    assert not state.exists() and not keys.exists()


# --- TLS 1.3 ------------------------------------------------------------------


def test_storage_over_tls(tls_cloud: tuple[str, str], cert: tuple[str, str]) -> None:
    url, token = tls_cloud
    assert url.startswith("https://")
    store = HttpStorage(url, token, verify=cert[0])
    store.put_payloads([(b"\x01" * 16, b"cipher")])
    assert store.get_payloads([b"\x01" * 16]) == [(b"\x01" * 16, b"cipher")]
    store.close()


def test_an_unknown_certificate_is_rejected(tls_cloud: tuple[str, str]) -> None:
    url, token = tls_cloud
    store = HttpStorage(url, token)  # system CAs: the self-signed certificate is not trusted
    with pytest.raises(httpx.ConnectError):
        store.get_payloads([b"\x01" * 16])
    store.close()


def test_plain_http_to_a_tls_port_fails(tls_cloud: tuple[str, str]) -> None:
    url, token = tls_cloud
    with pytest.raises(httpx.HTTPError):
        HttpStorage(url.replace("https://", "http://"), token).get_payloads([b"\x01" * 16])


def test_tls_below_1_3_is_refused(tls_cloud: tuple[str, str], cert: tuple[str, str]) -> None:
    url, token = tls_cloud
    old = ssl.create_default_context(cafile=cert[0])
    old.maximum_version = ssl.TLSVersion.TLSv1_2
    with httpx.Client(verify=old) as client, pytest.raises(httpx.ConnectError):
        client.post(f"{url}/payloads/get", json={"rids": []})
    new = ssl.create_default_context(cafile=cert[0])
    with httpx.Client(verify=new) as client:
        response = client.post(
            f"{url}/payloads/get", json={"rids": []}, headers={"Authorization": f"Bearer {token}"}
        )
        assert response.status_code == 200
        assert (
            response.extensions["network_stream"].get_extra_info("ssl_object").version()
            == "TLSv1.3"
        )


def test_do_and_du_over_tls_end_to_end(
    tls_cloud: tuple[str, str], cert: tuple[str, str], tmp_path: Path
) -> None:
    cs_url, cs_token = tls_cloud
    store = HttpStorage(cs_url, cs_token, verify=cert[0])
    state = PCSState(tmp_path / "pcs.sqlite")
    pcs = PCS(Config(m=16, h=4), KEYS, state, store, clock_ms=lambda: NOW)
    do_token, du_token = new_token(), new_token()
    state.add_user("owner", "do", hash_token(do_token))
    state.add_user("analyst", "du", hash_token(du_token))
    with serving(pcs_server.create_app(pcs, state), *cert) as pcs_url:
        do = DOClient(pcs_url, do_token, verify=cert[0])
        du = DUClient(pcs_url, du_token, verify=cert[0])
        handle = do.insert(VID, NOW, 7, b"over tls")
        pcs.build_batch()
        assert [r.data for r in du.query(7, 7)] == [b"over tls"]
        do.delete(handle)
        assert du.query(7, 7) == []
        do.close()
        du.close()
    store.close()
    state.close()


def test_a_localhost_call_takes_milliseconds_not_tens() -> None:
    """Regression: without TCP_NODELAY on the listener, each call waited ~40 ms for a
    delayed ACK. Generous bound: the fix measured about 2 ms."""
    import statistics
    import time

    token = new_token()
    app = cloud_server.create_app(MemoryStorage(), hash_token(token))
    with serving(app) as url:
        store = HttpStorage(url, token)
        store.search(b"\x00" * 16, "I2", b"\x00" * 32)
        times = []
        for _ in range(20):
            start = time.perf_counter()
            store.search(b"\x00" * 16, "I2", b"\x00" * 32)
            times.append(time.perf_counter() - start)
        store.close()
    assert statistics.median(times) < 0.02
