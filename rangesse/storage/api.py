"""The PCS-to-CS storage API: the seven calls of SPEC Section 8."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Literal, Protocol

from rangesse.crypto import label

DictName = Literal["I1", "I2"]
PayloadItem = tuple[bytes, bytes]  # (rid, ciphertext)
Pair = tuple[bytes, bytes]  # (label, value)


class StorageAPI(Protocol):
    def put_payloads(self, items: Sequence[PayloadItem]) -> None: ...

    def get_payloads(self, rids: Sequence[bytes]) -> list[tuple[bytes, bytes | None]]:
        """(rid, ciphertext), or (rid, None) when missing, in request order."""
        ...

    def delete_payloads(self, rids: Sequence[bytes]) -> None: ...

    def put_dict(self, index_id: bytes, name: DictName, entries: Sequence[Pair]) -> None: ...

    def search(self, index_id: bytes, name: DictName, token: bytes) -> list[bytes]:
        """Values in counter order c = 0, 1, ..., stopping at the first missing label."""
        ...

    def dump_dict(self, index_id: bytes, name: DictName) -> list[Pair]: ...

    def delete_index(self, index_id: bytes) -> None: ...


def follow_token(get: Callable[[bytes], bytes | None], token: bytes, l_lbl: int) -> list[bytes]:
    """CS-side Search(tk) (6.3). Needs only the public PRF and the token."""
    values: list[bytes] = []
    while True:
        value = get(label(token, len(values), l_lbl))
        if value is None:
            return values
        values.append(value)
