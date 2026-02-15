"""
Shared TTL cache used by multiple domain sub-analyzers.
"""
import time
from typing import Any, Optional


class TTLCache:
    """Minimal in-process TTL cache — no external dependency needed."""

    def __init__(self, ttl: int = 6 * 3600):
        self._ttl   = ttl
        self._store: dict[str, dict] = {}

    def get(self, key: str) -> Optional[Any]:
        entry = self._store.get(key)
        if entry and time.time() - entry["ts"] < self._ttl:
            return entry["val"]
        return None

    def set(self, key: str, val: Any) -> None:
        self._store[key] = {"val": val, "ts": time.time()}
