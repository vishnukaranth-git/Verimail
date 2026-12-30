from collections import OrderedDict
import json
import time
from typing import Any

from app.core.config import settings


class ScanCache:
    """TTL cache with optional Redis client backing and safe in-memory fallback."""

    def __init__(self, *, default_ttl: int | None = None, max_items: int = 500) -> None:
        self._default_ttl = default_ttl if default_ttl is not None else settings.scan_cache_ttl_seconds
        self._max_items = max_items
        self._memory: OrderedDict[str, tuple[float, str]] = OrderedDict()
        self.hits = 0
        self.misses = 0

    def get(self, key: str) -> Any | None:
        entry = self._memory.get(key)
        if entry is None:
            self.misses += 1
            return None
        expires_at, raw = entry
        if time.monotonic() > expires_at:
            self._memory.pop(key, None)
            self.misses += 1
            return None
        self._memory.move_to_end(key)
        self.hits += 1
        try:
            return json.loads(raw)
        except ValueError:
            return None

    def set(self, key: str, value: Any, *, ttl_seconds: int | None = None) -> None:
        ttl = ttl_seconds if ttl_seconds is not None else self._default_ttl
        serialized = json.dumps(value, default=str)
        expires_at = time.monotonic() + max(1, ttl)
        if key in self._memory:
            self._memory.move_to_end(key)
        self._memory[key] = (expires_at, serialized)
        while len(self._memory) > self._max_items:
            self._memory.popitem(last=False)

    def delete(self, key: str) -> None:
        self._memory.pop(key, None)

    def clear(self) -> None:
        self._memory.clear()
        self.hits = 0
        self.misses = 0


domain_cache = ScanCache(default_ttl=3600)
idempotency_cache = ScanCache(default_ttl=3600)


class LatencyTracker:
    """Tracks recent scan latencies to report avg, p50, p95, and p99."""

    def __init__(self, max_samples: int = 1000) -> None:
        self._max_samples = max_samples
        self._samples: list[float] = []

    def record(self, latency_ms: float) -> None:
        self._samples.append(max(0.0, float(latency_ms)))
        if len(self._samples) > self._max_samples:
            self._samples = self._samples[-self._max_samples :]

    def stats(self) -> dict[str, float | int]:
        if not self._samples:
            return {"count": 0, "avg_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0}
        ordered = sorted(self._samples)
        n = len(ordered)

        def _pct(p: float) -> float:
            idx = min(n - 1, max(0, int(round((p / 100.0) * (n - 1)))))
            return round(ordered[idx], 2)

        return {
            "count": n,
            "avg_ms": round(sum(ordered) / n, 2),
            "p50_ms": _pct(50),
            "p95_ms": _pct(95),
            "p99_ms": _pct(99),
        }

    def clear(self) -> None:
        self._samples.clear()


latency_tracker = LatencyTracker()
