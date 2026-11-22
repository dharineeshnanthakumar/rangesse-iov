"""Phase 2 as separate processes on localhost: the cloud, the PCS and one process per RSU.

Each runs its own server module (rangesse.cloud.server, rangesse.pcs.server,
rangesse.rsu.server) on 127.0.0.1 without TLS, which the specs allow on loopback only. The
cluster writes every token and key file into its folder, registers each RSU with its address
through the PCS admin API, and starts the RSU with the token register_rsu returned. Time is
real (wall clock); set short T, A, Delta and L through ``config`` (RANGESSE_* variables).
"""

from __future__ import annotations

import base64
import os
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import httpx
import numpy as np

from rangesse.crypto import hash_token as token_hash
from rangesse.crypto import new_token
from rangesse.sim.layout import Layout
from rangesse.sim.vehicles import Report, SimVehicle, place

PASSPHRASE = "phase2-cluster-local-only"  # noqa: S105 - a local test passphrase


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


def wait_for_port(port: int, proc: subprocess.Popen[bytes], timeout_s: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited early with code {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"nothing listening on port {port}")


def _secret(path: Path, value: str) -> Path:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(value + "\n")
    return path


class Cluster:
    def __init__(
        self, folder: Path, layout: Layout, config: Mapping[str, Any] | None = None
    ) -> None:
        self.folder = folder
        self.layout = layout
        self.env = dict(os.environ)
        self.env["RANGESSE_KEY_PASSPHRASE"] = PASSPHRASE
        root = str(Path(__file__).resolve().parents[2])
        self.env["PYTHONPATH"] = root + os.pathsep + self.env.get("PYTHONPATH", "")
        for k, v in (config or {}).items():
            self.env[f"RANGESSE_{k.upper()}"] = str(v)
        self.procs: dict[str, subprocess.Popen[bytes]] = {}
        self._logs: list[Any] = []
        self.rsu_urls: dict[int, str] = {}
        self.pcs_url = ""
        self.admin_url = ""
        self.du_token = ""
        self.hpke_public = b""
        self._admin: httpx.Client | None = None

    def _run(self, name: str, *args: str) -> subprocess.Popen[bytes]:
        log = open(self.folder / f"{name}.log", "wb")  # noqa: SIM115 - closed in stop()
        self._logs.append(log)
        proc = subprocess.Popen(  # noqa: S603 - our own modules, fixed arguments
            [sys.executable, "-m", *args], env=self.env, stdout=log, stderr=subprocess.STDOUT
        )
        self.procs[name] = proc
        return proc

    def start(self) -> Cluster:
        f = self.folder
        f.mkdir(parents=True, exist_ok=True)
        cs_token = _secret(f / "cs_token", new_token())
        admin_token = new_token()
        _secret(f / "admin_token", admin_token)
        fetch_tokens = f / "pcs_fetch_tokens.json"  # filled in by register_rsu

        cs_port = free_port()
        proc = self._run(
            "cloud", "rangesse.cloud.server", "--db", str(f / "cloud.sqlite"),
            "--trace", str(f / "cloud_trace.jsonl"), "--token-file", str(cs_token),
            "--port", str(cs_port),
        )  # fmt: skip
        wait_for_port(cs_port, proc)

        pcs_port, admin_port = free_port(), free_port()
        proc = self._run(
            "pcs", "rangesse.pcs.server", "--state", str(f / "pcs.sqlite"),
            "--keys", str(f / "master_keys.sealed"), "--hpke-key", str(f / "hpke.sealed"),
            "--cs-url", f"http://127.0.0.1:{cs_port}", "--cs-token-file", str(cs_token),
            "--admin-token-file", str(f / "admin_token"),
            "--rsu-fetch-token-file", str(fetch_tokens),
            "--port", str(pcs_port), "--admin-port", str(admin_port),
        )  # fmt: skip
        wait_for_port(pcs_port, proc)
        wait_for_port(admin_port, proc)
        self.pcs_url = f"http://127.0.0.1:{pcs_port}"
        self.admin_url = f"http://127.0.0.1:{admin_port}"
        self.hpke_public = bytes.fromhex((f / "hpke.sealed.pub").read_text().strip())
        self._admin = httpx.Client(
            base_url=self.admin_url,
            headers={"Authorization": f"Bearer {admin_token}"},
            timeout=30,
        )
        self.du_token = self.admin("POST", "/admin/users", json={"name": "du", "role": "du"})[
            "token"
        ]

        for site in self.layout.rsus:
            port = free_port()
            url = f"http://127.0.0.1:{port}"
            body = {
                "rsu_id": site.rsu_id,
                "lat": site.lat,
                "lon": site.lon,
                "coverage_m": site.coverage_m,
                "region_id": site.rsu_id,
                "url": url,
            }
            issued = self.admin("POST", "/admin/rsus", json=body)
            token_file = _secret(f / f"rsu{site.rsu_id}_token", issued["token"])
            # SPEC-QUESTION 67: the RSU gets only the hash of its own fetch token
            hash_file = _secret(
                f / f"rsu{site.rsu_id}_fetch_token.sha256", token_hash(issued["fetch_token"])
            )
            proc = self._run(
                f"rsu{site.rsu_id}", "rangesse.rsu.server", "--rsu-id", str(site.rsu_id),
                "--state", str(f / f"rsu{site.rsu_id}.sqlite"),
                "--trace", str(f / f"rsu{site.rsu_id}_trace.jsonl"),
                "--pcs-url", self.pcs_url, "--token-file", str(token_file),
                "--fetch-token-hash-file", str(hash_file), "--port", str(port),
            )  # fmt: skip
            wait_for_port(port, proc)
            self.rsu_urls[site.rsu_id] = url
        return self

    def admin(self, method: str, path: str, **kw: Any) -> Any:
        assert self._admin is not None
        r = self._admin.request(method, path, **kw)
        r.raise_for_status()
        return r.json()

    def register_vehicle(self, vid: bytes, public_key: bytes) -> None:
        self.admin(
            "POST",
            "/admin/vehicles",
            json={
                "vid": base64.b64encode(vid).decode(),
                "public_key": base64.b64encode(public_key).decode(),
            },
        )

    def stop(self) -> None:
        if self._admin is not None:
            self._admin.close()
        for proc in reversed(list(self.procs.values())):
            if proc.poll() is None:
                proc.terminate()
        for proc in self.procs.values():
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        for log in self._logs:
            log.close()

    def __enter__(self) -> Cluster:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()


def drive(
    cluster: Cluster,
    vehicles: int,
    seconds: float,
    report_interval_s: float = 1.0,
    move_speedup: float = 20.0,
    seed: int = 1,
    settle_s: float = 30.0,
) -> list[Report]:
    """Drive vehicles through the cluster's layout in real time, over HTTP. Vehicles cover
    ground ``move_speedup`` times faster than their reported speed, so they hand over between
    RSUs within seconds; time itself is real. Reports stop after ``seconds``; then the
    vehicles keep polling for acks and resending until all are acknowledged, at most
    ``settle_s``. Returns what was reported."""
    from rangesse import config as config_mod
    from rangesse.crypto import SigningKey
    from rangesse.vehicle.client import Vehicle
    from rangesse.vehicle.http import HttpRadio

    cfg = config_mod.load(env={k: v for k, v in cluster.env.items() if k.startswith("RANGESSE_")})
    gen = np.random.default_rng(seed)

    def client(i: int) -> Vehicle:
        vid = f"H{i:07d}".encode()
        key = SigningKey.generate()
        cluster.register_vehicle(vid, key.public_bytes())
        return Vehicle(vid, key, cluster.hpke_public, cfg)

    fleet = place(client, cluster.layout, vehicles, gen, report_interval_s)

    def session_of(v: SimVehicle) -> Callable[[int], str | None]:
        return lambda rsu_id: v.sessions.get(rsu_id)

    radios = {v.vid: HttpRadio(cluster.rsu_urls, session_for=session_of(v)) for v in fleet}
    reports: list[Report] = []
    start = time.monotonic()
    last = start
    while True:
        now = time.monotonic()
        sending = now - start < seconds
        if not sending and not any(v.client.unacked() for v in fleet):
            break
        if now - start > seconds + settle_s:
            break
        dt = now - last
        last = now
        for v in fleet:
            v.move(dt * (move_speedup - 1))  # step() below adds the real-time share
            r = v.step(now - start, int(time.time() * 1000), dt, radios[v.vid], sending)
            if r is not None:
                reports.append(r)
        time.sleep(0.05)
    for radio in radios.values():
        radio.close()
    return reports
