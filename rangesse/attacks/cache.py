"""Trace cache for the attack runner (harness side): one generated trace per scenario and seed,
kept under ``results/attacks/traces/<key>/``, gzipped, with a manifest, and shared by every
attack that reads it.

The key is a hash of the scenario's full description (configurations, simulation settings,
streams, run length, query count, seed, trace mode) and of the source code that generates
traces (the scheme, the simulation and the exporter, not the attacks). Editing an attack
reuses its traces; editing the scheme or the simulation makes new ones. The manifest records
the description, the mode, the git commit and whether the tree was dirty.

A trace is generated into a temporary folder next to its final place and renamed into place
only once complete, so an interrupted run never leaves a partial trace that looks finished.
"""

from __future__ import annotations

import dataclasses
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import time
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

MANIFEST = "manifest.json"
PACKAGE = Path(__file__).resolve().parent.parent  # rangesse/
# What generates a trace: everything but the attacks and the reporting
GENERATOR = (
    "*.py",
    "sim/*.py",
    "pcs/*.py",
    "rsu/*.py",
    "vehicle/*.py",
    "storage/*.py",
    "datagen/*.py",
    "eval/trace_export.py",
    "eval/workloads.py",
)
COMPRESSED = (".json", ".jsonl")


def generator_fingerprint() -> str:
    """SHA-256 over the trace-generating source files, in a fixed order."""
    h = hashlib.sha256()
    for pattern in GENERATOR:
        for path in sorted(PACKAGE.glob(pattern)):
            h.update(str(path.relative_to(PACKAGE)).encode())
            h.update(path.read_bytes())
    return h.hexdigest()


def _plain(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _plain(dataclasses.asdict(value))
    if isinstance(value, Mapping):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_plain(v) for v in value]
    return value


def key_of(spec: Mapping[str, Any]) -> str:
    """The cache key of a scenario description (plus the generator's fingerprint)."""
    body = json.dumps(
        {"spec": _plain(spec), "generator": generator_fingerprint()},
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(body.encode()).hexdigest()[:20]


def _git(*args: str) -> str | None:
    try:
        out = subprocess.run(  # noqa: S603 - fixed git arguments
            ["git", *args],  # noqa: S607
            cwd=PACKAGE.parent,
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip()


def compress(folder: Path) -> None:
    """Gzip every .json and .jsonl file under ``folder`` in place (name.json -> name.json.gz)."""
    for path in sorted(folder.rglob("*")):
        if path.is_file() and path.suffix in COMPRESSED:
            with path.open("rb") as src, gzip.open(f"{path}.gz", "wb", compresslevel=6) as dst:
                shutil.copyfileobj(src, dst)
            path.unlink()


def cached(
    root: Path, spec: Mapping[str, Any], generate: Callable[[Path], Any]
) -> tuple[Path, bool]:
    """The folder holding this scenario's trace, generating it first when it is not cached.
    Returns (folder, hit). ``generate(folder)`` writes the trace into ``folder``."""
    key = key_of(spec)
    final = root / key
    if (final / MANIFEST).exists():
        return final, True
    root.mkdir(parents=True, exist_ok=True)
    tmp = root / f".{key}.{uuid.uuid4().hex}.partial"
    started = time.time()
    try:
        generate(tmp)
        compress(tmp)
        manifest = {
            "key": key,
            "spec": _plain(spec),
            "mode": spec.get("mode", "real"),
            "generator_fingerprint": generator_fingerprint(),
            "git_commit": _git("rev-parse", "HEAD"),
            "git_dirty": bool(_git("status", "--porcelain", "--untracked-files=no")),
            "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "generation_s": round(time.time() - started, 1),
        }
        (tmp / MANIFEST).write_text(json.dumps(manifest, indent=1, default=str) + "\n")
        try:
            os.rename(tmp, final)
        except OSError:  # another worker finished the same scenario first: keep theirs
            if not (final / MANIFEST).exists():
                raise
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return final, False


def manifest(folder: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((folder / MANIFEST).read_text())
    return data
