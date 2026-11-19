"""The test-suite guard of conftest.py: binding a non-loopback address fails during tests."""

import socket
from pathlib import Path

import pytest

from rangesse.cloud import server as cloud_server
from rangesse.crypto import new_token
from tests import netguard


def test_the_guard_is_installed() -> None:
    assert netguard.installed()


@pytest.mark.parametrize("host", ["0.0.0.0", "", "192.0.2.1", "example.org"])
def test_non_loopback_ipv4_is_refused(host: str) -> None:
    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock,
        pytest.raises(netguard.NonLoopbackBind),
    ):
        sock.bind((host, 0))


@pytest.mark.skipif(not socket.has_ipv6, reason="no IPv6")
@pytest.mark.parametrize("host", ["::", "2001:db8::1"])
def test_non_loopback_ipv6_is_refused(host: str) -> None:
    with (
        socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock,
        pytest.raises(netguard.NonLoopbackBind),
    ):
        sock.bind((host, 0, 0, 0))


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.2", "localhost"])
def test_loopback_is_allowed(host: str) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        assert sock.getsockname()[1] > 0


def test_create_server_on_all_interfaces_is_refused() -> None:
    # create_server re-raises the guard's refusal as a plain OSError
    with pytest.raises(OSError, match="while attempting to bind"):
        socket.create_server(("0.0.0.0", 0))


def test_a_real_server_cannot_listen_publicly_even_with_insecure(tmp_path: Path) -> None:
    """The case that once leaked during a mutation run: main() told to serve on 0.0.0.0."""
    token = tmp_path / "token"
    token.write_text(new_token())
    args = [
        "--db", str(tmp_path / "cloud.sqlite"), "--trace", str(tmp_path / "trace.jsonl"),
        "--token-file", str(token), "--host", "0.0.0.0", "--port", "0", "--insecure",
    ]  # fmt: skip
    with pytest.raises((SystemExit, OSError)):  # the guard refuses; create_server re-raises
        cloud_server.main(args)
