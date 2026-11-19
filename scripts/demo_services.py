#!/usr/bin/env python3
"""The flow over the running services: start scripts/run_local.sh first.

Inserts 10,000 synthetic records in two halves and waits for the scheduler to build a batch
after each, runs five queries, deletes some records, forces a consolidation and queries again.
Every result is checked against a plaintext copy of the data kept by this script.

Run: .venv/bin/python scripts/demo_services.py [--records 10000]
"""

from __future__ import annotations

import argparse
import random
import sys
import time
from pathlib import Path
from typing import Any

import httpx

from rangesse.clients.do_client import DOClient
from rangesse.clients.du_client import DUClient
from rangesse.pcs.core import Record

QUERIES = [(0, 30), (40, 60), (60, 80), (100, 120), (120, 255)]
CHUNK = 1000


def synthetic(count: int, seed: int, now_ms: int) -> list[Record]:
    """Urban, highway and congested traffic. The full generator comes with the benchmarks (M7)."""
    gen = random.Random(seed)  # noqa: S311 - sample data only
    out = []
    for i in range(count):
        road = gen.random()
        if road < 0.4:
            speed = gen.gauss(40, 10)
        elif road < 0.8:
            speed = gen.gauss(100, 15)
        else:
            speed = abs(gen.gauss(5, 5))
        vid = f"V{gen.randrange(1, 501):05d}".encode()[:8].ljust(8, b"\x00")
        ts = now_ms - gen.randrange(0, 3_600_000)
        out.append(Record(vid, ts, int(speed), i.to_bytes(4, "big")))
    return out


class Admin:
    def __init__(self, url: str, token: str) -> None:
        self._http = httpx.Client(
            base_url=url, headers={"Authorization": f"Bearer {token}"}, timeout=600
        )

    def call(self, method: str, path: str, **kw: Any) -> Any:
        response = self._http.request(method, path, **kw)
        response.raise_for_status()
        return response.json()

    def stats(self) -> dict[str, Any]:
        result: dict[str, Any] = self.call("GET", "/admin/stats")
        return result


def wait_for_batch(admin: Admin, built_before: int, timeout_s: float) -> float:
    """Until the scheduler has built one more index and the open buffer is empty."""
    start = time.monotonic()
    while time.monotonic() - start < timeout_s:
        stats = admin.stats()
        if stats["indexes"] > built_before and stats["open_tuples"] == 0:
            return time.monotonic() - start
        time.sleep(0.5)
    sys.exit("timed out waiting for the scheduler to build a batch")


def heading(title: str) -> None:
    print()
    print(title)
    print("-" * len(title))


def check(du: DUClient, live: dict[int, Record]) -> bool:
    ok = True
    print(f"{'range':<12}{'results':>8}{'expected':>10}{'ms':>8}  match")
    for lo, hi in QUERIES:
        start = time.perf_counter()
        got = du.query(lo, hi)
        elapsed = (time.perf_counter() - start) * 1000
        want = {n for n, r in live.items() if lo <= min(r.speed, 255) <= hi}
        numbers = {int.from_bytes(r.data, "big") for r in got}
        match = numbers == want and len(got) == len(want)
        ok &= match
        print(
            f"[{lo}, {hi}]".ljust(12)
            + f"{len(got):>8}{len(want):>10}{elapsed:>8.0f}  {'yes' if match else 'NO'}"
        )
    return ok


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pcs-url", default="http://127.0.0.1:8000")
    parser.add_argument("--admin-url", default="http://127.0.0.1:8002")
    parser.add_argument(
        "--admin-token-file",
        default=str(Path(__file__).resolve().parent.parent / "local" / "admin_token"),
        help="written by scripts/run_local.sh",
    )
    parser.add_argument("--records", type=int, default=10_000)
    parser.add_argument("--deletes", type=int, default=200)
    args = parser.parse_args()

    admin = Admin(args.admin_url, Path(args.admin_token_file).read_text().strip())
    stats = admin.stats()
    interval = stats["scheduler"]["interval_s"] if stats["scheduler"] else None
    if interval is None:
        sys.exit("the PCS runs without a scheduler: start it with scripts/run_local.sh")
    suffix = str(int(time.time()))
    do_token = admin.call("POST", "/admin/users", json={"name": f"owner-{suffix}", "role": "do"})[
        "token"
    ]
    du_token = admin.call("POST", "/admin/users", json={"name": f"analyst-{suffix}", "role": "du"})[
        "token"
    ]
    do, du = DOClient(args.pcs_url, do_token), DUClient(args.pcs_url, du_token)
    print(f"Users created (DO and DU). Batch interval Delta = {interval} s.")

    data = synthetic(args.records, seed=2026, now_ms=int(time.time() * 1000))
    handles: dict[int, bytes] = {}
    live: dict[int, Record] = {}
    halves = [data[: len(data) // 2], data[len(data) // 2 :]]
    for number, half in enumerate(halves, start=1):
        heading(f"Insert {len(half)} records, then wait for batch {number}")
        built_before = admin.stats()["indexes"]
        start = time.perf_counter()
        for i in range(0, len(half), CHUNK):
            chunk = half[i : i + CHUNK]
            for record, handle in zip(chunk, do.insert_many(chunk), strict=True):
                n = int.from_bytes(record.data, "big")
                handles[n] = handle
                live[n] = Record(record.vid, record.ts, max(0, min(255, record.speed)), record.data)
        print(f"Inserted in {time.perf_counter() - start:.1f} s.")
        waited = wait_for_batch(admin, built_before, timeout_s=interval * 3 + 600)
        levels = admin.stats()["levels"]
        print(f"Batch built by the scheduler after {waited:.1f} s more. Levels: {levels}")

    heading("Five queries")
    ok = check(du, live)

    heading(f"Delete {args.deletes} records")
    gen = random.Random(7)  # noqa: S311
    for n in gen.sample(sorted(live), args.deletes):
        do.delete(handles[n])
        del live[n]
    print("Deleted. The tombstones wait in the open buffer.")

    heading("Force a batch and a consolidation")
    batch = admin.call("POST", "/admin/force_batch")["index"]
    print(f"Tombstone batch: {batch['n'] if batch else 0} tuples.")
    merges = admin.call("POST", "/admin/force_consolidate")["merges"]
    for merge in merges:
        new = merge["new"]
        print(
            f"Merged {len(merge['old'])} level-{merge['level']} indexes:"
            f" {merge['cancelled']} INS/DEL pairs cancelled, {new['n'] if new else 0} tuples kept."
        )
    if not merges:
        print("Nothing to merge now: the scheduler's own tick merged them first.")
    final = admin.stats()
    levels, records = final["levels"], final["directory_records"]
    print(f"Manifest levels now: {levels}. Records in the directory: {records}.")

    heading("The same five queries again")
    ok &= check(du, live)

    do.close()
    du.close()
    print()
    print("All results matched the plaintext copy." if ok else "SOME RESULTS DID NOT MATCH.")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
