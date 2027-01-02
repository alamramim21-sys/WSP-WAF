"""Bounded process-local discovery store used as a failure fallback."""
from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from typing import Any

from .models import EndpointKey, EndpointStats
from .redaction import redact_metadata


class MemoryDiscoveryStore:
    def __init__(
        self,
        ttl_seconds: int = 86_400,
        max_endpoints_per_host: int = 500,
        max_total_endpoints: int = 10_000,
    ):
        self.ttl_seconds = max(1, int(ttl_seconds))
        self.max_endpoints_per_host = max(1, int(max_endpoints_per_host))
        self.max_total_endpoints = max(1, int(max_total_endpoints))
        self._hosts: dict[tuple[str, str], dict[str, EndpointStats]] = {}
        self._path_methods: dict[tuple[tuple[str, str], str], dict[str, int]] = {}
        self._lru: OrderedDict[tuple[tuple[str, str], str], None] = OrderedDict()
        self._lock = asyncio.Lock()

    async def observe(self, metadata: dict[str, Any], *, now: int | None = None) -> dict[str, bool]:
        safe = redact_metadata(metadata)
        if not safe["host"]:
            return {"new_endpoint": False, "new_method_on_known_path": False}
        timestamp = int(time.time()) if now is None else int(now)
        key = EndpointKey(safe["host"], safe["method"], safe["path_template"])
        namespace = (safe.get("tenant_id", ""), key.host)
        async with self._lock:
            host_items = self._hosts.setdefault(namespace, {})
            self._expire(namespace, host_items, timestamp)
            host_items = self._hosts.setdefault(namespace, {})
            previous = host_items.get(key.endpoint_id)
            path_key = (namespace, key.path_template)
            methods = self._path_methods.get(path_key, {})
            signals = {
                "new_endpoint": previous is None,
                "new_method_on_known_path": previous is None and bool(methods),
            }
            if previous is None:
                previous = EndpointStats(key, 0, timestamp, timestamp)
                host_items[key.endpoint_id] = previous
                methods = self._path_methods.setdefault(path_key, {})
                methods[key.method] = methods.get(key.method, 0) + 1
            else:
                host_items.pop(key.endpoint_id)
                host_items[key.endpoint_id] = previous
            self._lru[(namespace, key.endpoint_id)] = None
            self._lru.move_to_end((namespace, key.endpoint_id))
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
            self._cap_host(namespace, host_items)
            self._cap_total()
            return signals

    async def list_endpoints(self, host: str, tenant_id: str = "") -> list[dict[str, Any]]:
        timestamp = int(time.time())
        async with self._lock:
            namespace = (str(tenant_id or ""), host.lower())
            host_items = self._hosts.get(namespace, {})
            self._expire(namespace, host_items, timestamp)
            return [
                item.as_dict()
                for item in sorted(host_items.values(), key=lambda value: (-value.count, value.key.path_template, value.key.method))
            ]

    def _expire(
        self, namespace: tuple[str, str], items: dict[str, EndpointStats], now: int
    ) -> None:
        expired = [
            endpoint_id for endpoint_id, item in items.items()
            if item.last_seen + self.ttl_seconds <= now
        ]
        for endpoint_id in expired:
            self._remove(namespace, items, endpoint_id)
        if not items:
            self._hosts.pop(namespace, None)

    def _cap_host(self, namespace: tuple[str, str], items: dict[str, EndpointStats]) -> None:
        while len(items) > self.max_endpoints_per_host:
            oldest = next(iter(items))
            self._remove(namespace, items, oldest)

    def _cap_total(self) -> None:
        while len(self._lru) > self.max_total_endpoints:
            (namespace, endpoint_id), _ = self._lru.popitem(last=False)
            items = self._hosts.get(namespace)
            if items is not None:
                self._remove(namespace, items, endpoint_id)
                if not items:
                    self._hosts.pop(namespace, None)

    def _remove(
        self, namespace: tuple[str, str], items: dict[str, EndpointStats], endpoint_id: str
    ) -> None:
        item = items.pop(endpoint_id, None)
        if item is not None:
            path_key = (namespace, item.key.path_template)
            methods = self._path_methods.get(path_key, {})
            count = methods.get(item.key.method, 0) - 1
            if count > 0:
                methods[item.key.method] = count
            else:
                methods.pop(item.key.method, None)
            if not methods:
                self._path_methods.pop(path_key, None)
        self._lru.pop((namespace, endpoint_id), None)

    @staticmethod
    def _increment(counter: dict[str, int], key: str) -> None:
        if key in counter:
            counter[key] += 1
        elif len(counter) < 16:
            counter[key] = 1
        else:
            counter["other"] = counter.get("other", 0) + 1
