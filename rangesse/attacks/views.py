"""Loads adversary views, and nothing else (A §2 rule 1).

The cloud's view is ``adversary/cloud/adversary_view.json`` (or ``adversary/adversary_view.json``
for a Phase 1 export); an RSU's view is ``adversary/rsu_<id>/adversary_view.json``. The loader
refuses any path inside a ground-truth folder and any file that is not an adversary view.
"""

from __future__ import annotations

import gzip
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CLOUD_FORMAT = "rangesse-adversary-view/1"
RSU_FORMAT = "rangesse-rsu-adversary-view/1"
VIEW_FILE = "adversary_view.json"


class NotAnAdversaryView(ValueError):
    """The path is not an adversary view, or lies in a ground-truth folder."""


@dataclass(frozen=True)
class Search:
    index_id: str
    name: str  # "I1" or "I2"
    token: str
    response_count: int


@dataclass(frozen=True)
class Query:
    """One query, as the cloud segments it (TRACE_FORMAT, "Segmentation assumption")."""

    number: int
    time: float
    index_ids: tuple[str, ...]
    searches: tuple[Search, ...]
    fetched_rids: tuple[str, ...]
    missing_rids: tuple[str, ...]


@dataclass(frozen=True)
class Event:
    """A cloud call outside any query: uploads, merges, deletions."""

    time: float
    call: str
    index_id: str | None
    name: str | None
    rids: tuple[str, ...]
    missing_rids: tuple[str, ...]
    count: int | None
    bytes: int | None


@dataclass(frozen=True)
class CloudView:
    public_parameters: dict[str, Any]
    queries: tuple[Query, ...]
    events: tuple[Event, ...]


@dataclass(frozen=True)
class RsuEvent:
    time: float
    event: str
    status: str | None
    session: str | None
    digests: tuple[str, ...]
    flush_id: str | None
    attempt: int | None
    count: int | None
    acks: int | None
    found: bool | None
    bytes: int | None


@dataclass(frozen=True)
class RsuView:
    rsu_id: int
    public_parameters: dict[str, Any]
    events: tuple[RsuEvent, ...]


def _resolve(folder: Path) -> Path:
    """The view file in a folder: adversary_view.json, or its gzipped copy (a cached trace)."""
    path = Path(folder)
    if path.is_dir():
        plain = path / VIEW_FILE
        path = (
            plain
            if plain.exists() or not (path / f"{VIEW_FILE}.gz").exists()
            else (path / f"{VIEW_FILE}.gz")
        )
    if path.name not in (VIEW_FILE, f"{VIEW_FILE}.gz"):
        raise NotAnAdversaryView(f"{path} is not an {VIEW_FILE}")
    if any("ground_truth" in part for part in path.resolve().parts):
        raise NotAnAdversaryView(f"{path} is inside a ground-truth folder")
    return path


def _read(folder: Path, fmt: str) -> dict[str, Any]:
    path = _resolve(folder)
    raw = gzip.decompress(path.read_bytes()) if path.suffix == ".gz" else path.read_bytes()
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or data.get("format") != fmt:
        raise NotAnAdversaryView(f"{path} is not a {fmt} file")
    return data


def _tuple(value: Any) -> tuple[str, ...]:
    return tuple(value or ())


def load_cloud_view(folder: Path) -> CloudView:
    data = _read(folder, CLOUD_FORMAT)
    queries = tuple(
        Query(
            number=int(q["query"]),
            time=float(q["time"]),
            index_ids=_tuple(q["index_ids"]),
            searches=tuple(
                Search(s["index_id"], s["name"], s["token"], int(s["response_count"]))
                for s in q["searches"]
            ),
            fetched_rids=_tuple(q["fetched_rids"]),
            missing_rids=_tuple(q["missing_rids"]),
        )
        for q in data["queries"]
    )
    events = tuple(
        Event(
            time=float(e["time"]),
            call=e["call"],
            index_id=e.get("index_id"),
            name=e.get("name"),
            rids=_tuple(e.get("rids")),
            missing_rids=_tuple(e.get("missing_rids")),
            count=e.get("count"),
            bytes=e.get("bytes"),
        )
        for e in data["events"]
    )
    return CloudView(dict(data["public_parameters"]), queries, events)


def load_rsu_view(folder: Path) -> RsuView:
    data = _read(folder, RSU_FORMAT)
    events = tuple(
        RsuEvent(
            time=float(e["time"]),
            event=e["event"],
            status=e.get("status"),
            session=e.get("session"),
            digests=_tuple(e.get("digests")),
            flush_id=e.get("flush_id"),
            attempt=e.get("attempt"),
            count=e.get("count"),
            acks=e.get("acks"),
            found=e.get("found"),
            bytes=e.get("bytes"),
        )
        for e in data["events"]
    )
    return RsuView(int(data["rsu_id"]), dict(data["public_parameters"]), events)
