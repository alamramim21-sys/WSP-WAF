"""Fail-open passive discovery service with Redis-to-memory fallback."""
from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Any, Callable

from .memory_store import MemoryDiscoveryStore
from .normalizer import normalize_path
from .redaction import redact_metadata, safe_content_type

log = logging.getLogger("wsp.discovery")


class DiscoveryService:
    def __init__(
        self,
        primary_store,
        fallback_store: MemoryDiscoveryStore | None = None,
        *,
        enabled: bool = True,
        on_error: Callable[[], None] | None = None,
        on_fallback: Callable[[], None] | None = None,
        primary_timeout_seconds: float = 0.25,
    ):
        self.primary_store = primary_store
        self.fallback_store = fallback_store or MemoryDiscoveryStore()
        self.enabled = enabled
        self.on_error = on_error
        self.on_fallback = on_fallback
        self.primary_timeout_seconds = max(0.01, float(primary_timeout_seconds))

    def _notify(self, callback: Callable[[], None] | None) -> None:
        if callback is not None:
            try:
                callback()
            except Exception:
                log.warning("discovery metric callback failed")

    async def observe(
        self,
        request_meta: dict[str, Any],
        response_meta: dict[str, Any],
        *,
        now: int | None = None,
    ) -> dict[str, bool]:
        if not self.enabled:
            return {"new_endpoint": False, "new_method_on_known_path": False}
        metadata = redact_metadata({
            "host": request_meta.get("host"),
            "tenant_id": request_meta.get("tenant_id", ""),
            "method": request_meta.get("method"),
            "path_template": normalize_path(request_meta.get("path", "/")),
            "content_type": safe_content_type(request_meta.get("content_type")),
        })
        status = response_meta.get("status_code")
        try:
            status_int = int(status)
        except (TypeError, ValueError):
            status_int = 0
        metadata["status_class"] = f"{status_int // 100}xx" if 100 <= status_int <= 599 else "unknown"
        timestamp = int(time.time()) if now is None else int(now)
        try:
            return await asyncio.wait_for(
                self.primary_store.observe(metadata, now=timestamp),
                timeout=self.primary_timeout_seconds,
            )
        except Exception as exc:
            log.warning("redis discovery unavailable; using memory fallback (%s)", type(exc).__name__)
            self._notify(self.on_error)
            result = await self.fallback_store.observe(metadata, now=timestamp)
            self._notify(self.on_fallback)
            return result

    async def list_endpoints(self, host: str, tenant_id: str = "") -> list[dict[str, Any]]:
        safe_host = str(host or "").strip().lower()
        if not safe_host or not re.fullmatch(r"[a-z0-9.-]{1,253}", safe_host):
            return []
        try:
            primary = await asyncio.wait_for(
                self.primary_store.list_endpoints(safe_host, tenant_id),
                timeout=self.primary_timeout_seconds,
            )
        except Exception as exc:
            log.warning("redis discovery read unavailable; using memory fallback (%s)", type(exc).__name__)
            self._notify(self.on_error)
            return await self.fallback_store.list_endpoints(safe_host, tenant_id)
        if self.primary_store is self.fallback_store:
            return primary
        fallback = await self.fallback_store.list_endpoints(safe_host, tenant_id)
        return self._merge(primary, fallback, self.fallback_store.max_endpoints_per_host)

    async def summary(self, host: str, tenant_id: str = "") -> dict[str, Any]:
        endpoints = await self.list_endpoints(host, tenant_id)
        return {
            "host": host.lower(),
            "endpoint_count": len(endpoints),
            "request_count": sum(item["count"] for item in endpoints),
            "new_endpoint_count": sum(bool(item["signals"].get("new_endpoint")) for item in endpoints),
            "new_method_count": sum(bool(item["signals"].get("new_method_on_known_path")) for item in endpoints),
        }

    @staticmethod
    def _merge(primary: list[dict], fallback: list[dict], limit: int) -> list[dict]:
        merged = {
            (item["host"], item["method"], item["path_template"]): {
                **item,
                "content_types": dict(item["content_types"]),
                "status_classes": dict(item["status_classes"]),
                "signals": dict(item["signals"]),
            }
            for item in primary
        }
        for item in fallback:
            key = (item["host"], item["method"], item["path_template"])
            current = merged.get(key)
            if current is None:
                merged[key] = {
                    **item,
                    "content_types": dict(item["content_types"]),
                    "status_classes": dict(item["status_classes"]),
                    "signals": dict(item["signals"]),
                }
                continue
            current["count"] += item["count"]
            current["first_seen"] = min(current["first_seen"], item["first_seen"])
            current["last_seen"] = max(current["last_seen"], item["last_seen"])
            for field in ("content_types", "status_classes"):
                for name, count in item[field].items():
                    current[field][name] = current[field].get(name, 0) + count
            for name, value in item["signals"].items():
                current["signals"][name] = current["signals"].get(name, False) or value
        ordered = sorted(
            merged.values(),
            key=lambda item: (-item["count"], item["path_template"], item["method"]),
        )
        return ordered[:limit]
