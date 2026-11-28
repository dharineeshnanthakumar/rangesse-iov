"""A1 step 1: which index owns which payload rid (A §3), from the cloud's events alone.

- A build uploads its payloads, then its index. A build pass of several regions uploads every
  region's payloads first and then every region's dictionaries, in the same order
  (SPEC-QUESTION 76), so payload uploads and new indexes are paired first in, first out. A build
  of tombstones only uploads no payloads: its I2 entry count, which fixes n (L1, spec §10),
  says whether the next payload upload can be its own.
- A merge downloads its parents (``dump_dict``), then uploads the merged index. The merged
  index owns the union of its parents' rids, minus the purge set (``delete_payloads``). With
  rekeying, it owns the rids uploaded during the merge instead.

The code of the scheme is public, so this order is known to the attacker.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field

from rangesse.attacks.views import CloudView


@dataclass
class Ownership:
    owner: dict[str, set[str]] = field(default_factory=dict)  # index_id -> rids it holds
    created: dict[str, float] = field(default_factory=dict)  # index_id -> upload time
    deleted: dict[str, float] = field(default_factory=dict)  # index_id -> delete_index time
    parents: dict[str, tuple[str, ...]] = field(default_factory=dict)  # merged -> parents
    entries: dict[str, int] = field(default_factory=dict)  # index_id -> I2 entry count

    def alive(self, t: float) -> list[str]:
        """Indexes uploaded at or before t and not deleted by then."""
        return [
            i
            for i, c in self.created.items()
            if c <= t and (i not in self.deleted or self.deleted[i] > t)
        ]


def _padded(count: int, x: int) -> int:
    target = 1
    while target < count:
        target *= x
    return target


def i2_entry_count(n: int, x: int) -> int:
    """Stored I2 entries of an index over n tuples, from the public TDAG definition (spec 6.1,
    6.4, 6.5): every node over positions [0, M2) covering at least one of the n positions
    stores its list padded to a power of x."""
    if n < 1:
        raise ValueError("n must be at least 1")
    m2 = 1 << max(1, (n - 1).bit_length())
    total = n  # level 0: one entry per position, each list of length 1
    k = 1
    while (1 << k) <= m2:
        size, half = 1 << k, 1 << (k - 1)
        for s in range(0, m2 - size + 1, half):
            c = min(max(n - s, 0), size)
            if c:
                total += _padded(c, x)
        k += 1
    return total


def n_from_entries(entries: int, x: int, limit: int = 1 << 22) -> int | None:
    """The n whose I2 entry count is ``entries``, or None."""
    lo, hi = 1, 1
    while i2_entry_count(hi, x) < entries:
        hi *= 2
        if hi > limit:
            return None
    while lo < hi:
        mid = (lo + hi) // 2
        if i2_entry_count(mid, x) < entries:
            lo = mid + 1
        else:
            hi = mid
    return lo if i2_entry_count(lo, x) == entries else None


def attribute(view: CloudView) -> Ownership:
    """Who owns which rid, from the cloud's events in time order."""
    x = int(view.public_parameters.get("x", 2))
    own = Ownership()
    pending: deque[tuple[str, ...]] = deque()  # payload uploads of a build pass, in order
    dumps: list[str] = []  # parents downloaded since the last upload of an index
    merge_payloads: list[str] = []  # rids uploaded during a merge (rekeying)
    purged: set[str] = set()
    for e in view.events:
        if e.call == "put_payloads":
            if dumps:
                merge_payloads.extend(e.rids)
            else:
                pending.append(e.rids)
        elif e.call == "dump_dict" and e.index_id is not None:
            if e.index_id not in dumps:
                dumps.append(e.index_id)
        elif e.call == "put_dict" and e.index_id is not None:
            if e.name == "I2" and e.count is not None:
                own.entries[e.index_id] = int(e.count)
            if e.index_id in own.owner:
                continue  # the same index's other dictionary (remote I1)
            own.created[e.index_id] = e.time
            if dumps:
                if merge_payloads:
                    rids = set(merge_payloads)
                else:
                    rids = set().union(*(own.owner.get(p, set()) for p in dumps))
                own.parents[e.index_id] = tuple(dumps)
                dumps, merge_payloads = [], []
            else:
                rids = set()
                if pending:
                    n = n_from_entries(int(e.count), x) if e.name == "I2" and e.count else None
                    # A build of tombstones only has no payload upload of its own
                    if n is None or len(pending[0]) <= n:
                        rids = set(pending.popleft())
            own.owner[e.index_id] = rids - purged
        elif e.call == "delete_payloads":
            purged |= set(e.rids)
            for rids in own.owner.values():
                rids.difference_update(e.rids)
        elif e.call == "delete_index" and e.index_id is not None:
            own.deleted.setdefault(e.index_id, e.time)
    return own


def split_fetch(
    fetched: Sequence[str], index_ids: Sequence[str], own: Ownership
) -> dict[str, frozenset[str]]:
    """One query's fetched rids, split by the searched index that owns each (A §3 step 2)."""
    out: dict[str, set[str]] = {i: set() for i in index_ids}
    for rid in fetched:
        for i in index_ids:
            if rid in own.owner.get(i, ()):
                out[i].add(rid)
                break
    return {i: frozenset(s) for i, s in out.items() if s}
