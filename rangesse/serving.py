"""How the two servers listen (spec section 4, transport).

Without TLS a server may bind only a loopback address, unless the operator passes --insecure.
With a certificate and key, it serves TLS 1.3 only.
"""

from __future__ import annotations

import argparse
import ipaddress
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

import uvicorn
from fastapi import FastAPI


class InsecureBind(ValueError):
    """A non-loopback address without TLS, and no --insecure."""


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:  # a host name other than localhost: not known to be loopback
        return False


def check_bind(host: str, tls: bool, insecure: bool) -> None:
    if not tls and not insecure and not is_loopback(host):
        raise InsecureBind(
            f"refusing to serve plain HTTP on {host}: give --tls-cert and --tls-key,"
            " or --insecure to override"
        )


def check_listen(host: str, certfile: str | None, keyfile: str | None, insecure: bool) -> None:
    """Startup check, before anything is opened: certificate and key come together, and plain
    HTTP only on loopback unless insecure."""
    if (certfile is None) != (keyfile is None):
        raise InsecureBind("give both --tls-cert and --tls-key, or neither")
    check_bind(host, certfile is not None, insecure)


def add_tls_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--tls-cert", help="PEM certificate; enables TLS 1.3")
    parser.add_argument("--tls-key", help="PEM private key for --tls-cert")
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="allow plain HTTP on a non-loopback address (not for deployment)",
    )


def server_config(
    app: FastAPI,
    host: str,
    port: int,
    certfile: str | None = None,
    keyfile: str | None = None,
    **options: object,
) -> uvicorn.Config:
    """A uvicorn config, loaded, with TLS 1.3 as the minimum when a certificate is given."""
    if (certfile is None) != (keyfile is None):
        raise ValueError("give both a TLS certificate and its key, or neither")
    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        ssl_certfile=certfile,
        ssl_keyfile=keyfile,
        **options,  # type: ignore[arg-type]
    )
    config.load()
    if config.ssl is not None:
        config.ssl.minimum_version = ssl.TLSVersion.TLSv1_3
    return config


def listening_socket(host: str, port: int) -> socket.socket:
    """A listening TCP socket with TCP_NODELAY set, which accepted connections inherit (Linux).

    Without it, a response written as headers then body waits for the client's delayed ACK:
    about 40 ms per call on localhost. uvicorn's own binding avoids most of that but still
    measured about 3.5 ms per call, against about 1.8 ms with this socket.
    """
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.create_server((host, port), family=family)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return sock


def serve(app: FastAPI, host: str, port: int, cert: str | None, key: str | None) -> None:
    """Serve app until interrupted (the servers' main functions)."""
    sock = listening_socket(host, port)
    try:
        uvicorn.Server(server_config(app, host, port, cert, key)).run(sockets=[sock])
    finally:
        sock.close()


@contextmanager
def serve_in_thread(app: FastAPI, cert: str | None = None, key: str | None = None) -> Iterator[str]:
    """Serve app on 127.0.0.1, on a free port, in a background thread. Yields the base URL
    (https when a certificate and key are given). Used by the tests and the benchmarks."""
    sock = listening_socket("127.0.0.1", 0)  # the OS picks a free port
    port = sock.getsockname()[1]
    config = server_config(app, "127.0.0.1", port, cert, key, log_level="warning", lifespan="off")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline or not thread.is_alive():
            sock.close()
            raise RuntimeError("server did not start")
        time.sleep(0.01)
    try:
        yield f"{'https' if cert else 'http'}://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(10)
        sock.close()
