"""Field-for-field comparison of two exported trace folders, with opaque values (rids, index
ids, tokens, labels, digests, sessions, flush ids) compared up to one consistent one-to-one
renaming (SPEC-QUESTION 94). Every other value (times, calls, counts, sizes, speeds, ordering,
structure) must be equal."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

# Keys whose values (a string, or a list of strings) are opaque identifiers
OPAQUE_KEYS = {
    "digest", "digests", "token", "labels", "flush_id", "session", "rid", "rids", "index_id",
    "index_ids", "fetched_rids", "missing_rids", "missing", "replaces", "replaced_by",
}  # fmt: skip
# Keys whose value is a dict keyed by opaque identifiers
OPAQUE_KEYED = {"envelopes"}


class Renaming:
    """A one-to-one map from the first run's opaque values to the second's."""

    def __init__(self) -> None:
        self.a2b: dict[str, str] = {}
        self.b2a: dict[str, str] = {}

    def same(self, a: Any, b: Any) -> bool:
        if a is None or b is None:
            return a is b
        if not isinstance(a, str) or not isinstance(b, str):
            return bool(a == b)
        if a in self.a2b:
            return self.a2b[a] == b
        if b in self.b2a:
            return False
        self.a2b[a], self.b2a[b] = b, a
        return True


def _diff(a: Any, b: Any, where: str, key: str | None, ren: Renaming, out: list[str]) -> None:
    if len(out) >= 20:
        return
    if key in OPAQUE_KEYS:
        if isinstance(a, list) and isinstance(b, list):
            if len(a) != len(b):
                out.append(f"{where}: {len(a)} vs {len(b)} items")
                return
            for k, (x, y) in enumerate(zip(a, b, strict=True)):
                if not ren.same(x, y):
                    out.append(f"{where}[{k}]: {x!r} vs {y!r} (renaming)")
                    return
        elif not ren.same(a, b):
            out.append(f"{where}: {a!r} vs {b!r} (renaming)")
        return
    if isinstance(a, dict) and isinstance(b, dict):
        if key in OPAQUE_KEYED:
            if len(a) != len(b):
                out.append(f"{where}: {len(a)} vs {len(b)} keys")
                return
            for (ka, va), (kb, vb) in zip(a.items(), b.items(), strict=True):
                if not ren.same(ka, kb):
                    out.append(f"{where}: key {ka!r} vs {kb!r} (renaming)")
                    return
                _diff(va, vb, f"{where}.{ka}", None, ren, out)
            return
        if list(a) != list(b):
            out.append(f"{where}: keys {sorted(set(a) ^ set(b))} differ")
            return
        for k in a:
            _diff(a[k], b[k], f"{where}.{k}", k, ren, out)
        return
    if isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            out.append(f"{where}: {len(a)} vs {len(b)} items")
            return
        for k, (x, y) in enumerate(zip(a, b, strict=True)):
            _diff(x, y, f"{where}[{k}]", None, ren, out)
        return
    if a != b or type(a) is not type(b):
        out.append(f"{where}: {a!r} vs {b!r}")


def load(path: Path) -> Any:
    raw = gzip.decompress(path.read_bytes()) if path.suffix == ".gz" else path.read_bytes()
    text = raw.decode("utf-8")
    name = path.name.removesuffix(".gz")
    if name.endswith(".jsonl"):
        return [json.loads(line) for line in text.splitlines() if line]
    return json.loads(text)


def compare_folders(a: Path, b: Path, ignore: tuple[str, ...] = ()) -> list[str]:
    """Differences between two exported folders (empty when equivalent). One renaming is
    shared by every file, so an identifier must map the same way everywhere. ``ignore`` names
    top-level keys to skip in every file (for example a field a test sets differently)."""
    files_a = sorted(p.relative_to(a) for p in a.rglob("*") if p.is_file())
    files_b = sorted(p.relative_to(b) for p in b.rglob("*") if p.is_file())
    if files_a != files_b:
        return [f"file lists differ: {sorted(set(map(str, files_a)) ^ set(map(str, files_b)))}"]
    ren = Renaming()
    out: list[str] = []
    for rel in files_a:
        x, y = load(a / rel), load(b / rel)
        if isinstance(x, dict) and isinstance(y, dict):
            for k in ignore:
                x.pop(k, None)
                y.pop(k, None)
        _diff(x, y, str(rel), None, ren, out)
    return out
