"""Bounded process-local discovery store used as a failure fallback."""
from __future__ import annotations

import asyncio
import time
from typing import Any

from .models import EndpointKey, EndpointStats
from .redaction import redact_metadata


class MemoryDiscoveryStore:
    def __init__(self, ttl_seconds: int = 86_400, max_endpoints_per_host: int = 500):
        self.ttl_seconds = max(1, int(ttl_seconds))
        self.max_endpoints_per_host = max(1, int(max_endpoints_per_host))
        self._hosts: dict[str, dict[str, EndpointStats]] = {}
        self._lock = asyncio.Lock()

    async def observe(self, metadata: dict[str, Any], *, now: int | None = None) -> dict[str, bool]:
        safe = redact_metadata(metadata)
        if not safe["host"]:
            return {"new_endpoint": False, "new_method_on_known_path": False}
        timestamp = int(time.time()) if now is None else int(now)
        key = EndpointKey(safe["host"], safe["method"], safe["path_template"])
        async with self._lock:
            host_items = self._hosts.setdefault(key.host, {})
            self._expire(host_items, timestamp)
            previous = host_items.get(key.endpoint_id)
            known_path = any(item.key.path_template == key.path_template for item in host_items.values())
            signals = {
                "new_endpoint": previous is None,
                "new_method_on_known_path": previous is None and known_path,
            }
            if previous is None:
                previous = EndpointStats(key, 0, timestamp, timestamp)
                host_items[key.endpoint_id] = previous
            previous.count += 1
            previous.last_seen = timestamp
            self._increment(previous.content_types, safe["content_type"])
            status_class = str(metadata.get("status_class") or "unknown")
            if status_class not in {"1xx", "2xx", "3xx", "4xx", "5xx"}:
                status_class = "unknown"
            self._increment(previous.status_classes, status_class)
            previous.signals["new_endpoint"] = previous.signals.get("new_endpoint", False) or signals["new_endpoint"]
            previous.signals["new_method_on_known_path"] = (
                previous.signals.get("new_method_on_known_path", False)
                or signals["new_method_on_known_path"]
            )
            self._cap(host_items)
            return signals

    async def list_endpoints(self, host: str) -> list[dict[str, Any]]:
        timestamp = int(time.time())
        async with self._lock:
            host_items = self._hosts.get(host.lower(), {})
            self._expire(host_items, timestamp)
            return [
                item.as_dict()
                for item in sorted(host_items.values(), key=lambda value: (-value.count, value.key.path_template, value.key.method))
            ]

    def _expire(self, items: dict[str, EndpointStats], now: int) -> None:
        expired = [
            endpoint_id for endpoint_id, item in items.items()
            if item.last_seen + self.ttl_seconds <= now
        ]
        for endpoint_id in expired:
            del items[endpoint_id]

    def _cap(self, items: dict[str, EndpointStats]) -> None:
        while len(items) > self.max_endpoints_per_host:
            oldest_least_frequent = min(
                items, key=lambda endpoint_id: (items[endpoint_id].count, items[endpoint_id].last_seen)
            )
            del items[oldest_least_frequent]

    @staticmethod
    def _increment(counter: dict[str, int], key: str) -> None:
        if key in counter:
            counter[key] += 1
        elif len(counter) < 16:
            counter[key] = 1
        else:
            counter["other"] = counter.get("other", 0) + 1
