"""The PCS's fetch tokens, one per RSU (P2 §4, SPEC-QUESTION 67).

The PCS presents each RSU's own token on fetch_unsent, so a token leaked by one RSU opens no
other RSU. The tokens are secrets: they live in their own file (``--rsu-fetch-token-file``), a
JSON object from rsu_id to token, never in the registry. register_rsu adds an entry; the file
is rewritten atomically with mode 0600.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path


class FetchTokens:
    def __init__(
        self, path: str | Path | None = None, tokens: dict[int, str] | None = None
    ) -> None:
        """``path`` None keeps the map in memory only (tests and simulation)."""
        self._path = None if path is None else Path(path)
        self._lock = threading.Lock()
        self._tokens: dict[int, str] = dict(tokens or {})
        if self._path is not None and self._path.exists():
            raw = json.loads(self._path.read_text())
            if not isinstance(raw, dict):
                raise ValueError("fetch token file must hold a JSON object")
            for key, token in raw.items():
                if not isinstance(token, str) or not token:
                    raise ValueError(f"bad fetch token for RSU {key}")
                self._tokens[int(key)] = token

    def get(self, rsu_id: int) -> str | None:
        with self._lock:
            return self._tokens.get(rsu_id)

    def set(self, rsu_id: int, token: str) -> None:
        with self._lock:
            self._tokens[rsu_id] = token
            if self._path is not None:
                self._write()

    def _write(self) -> None:
        assert self._path is not None
        tmp = self._path.with_name(self._path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({str(k): v for k, v in sorted(self._tokens.items())}, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self._path)
