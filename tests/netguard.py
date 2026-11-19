"""Test-suite guard: no test may listen on anything but a loopback address.

Installed by conftest.py before any test runs. It wraps socket.socket.bind, which every
server path uses (uvicorn, asyncio, socket.create_server), and refuses an IPv4 or IPv6
address that is not loopback, including "" and "0.0.0.0" (all interfaces). Unix sockets and
outgoing connections are not affected.
"""

import ipaddress
import socket
from typing import Any

_original_bind = socket.socket.bind


class NonLoopbackBind(PermissionError):
    """A test tried to bind a non-loopback address."""


def _is_loopback(host: object) -> bool:
    if not isinstance(host, str):
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.split("%")[0]).is_loopback  # drop an IPv6 zone
    except ValueError:
        return False  # "" (all interfaces) or a host name


def _guarded_bind(self: socket.socket, address: Any) -> None:
    if self.family in (socket.AF_INET, socket.AF_INET6):
        host = address[0] if isinstance(address, tuple) else address
        if not _is_loopback(host):
            raise NonLoopbackBind(f"test guard: refusing to bind {host!r}; tests use loopback only")
    _original_bind(self, address)


def install() -> None:
    socket.socket.bind = _guarded_bind  # type: ignore[method-assign]


def installed() -> bool:
    return socket.socket.bind is _guarded_bind
