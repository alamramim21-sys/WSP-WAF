"""Fail-open passive discovery service with Redis-to-memory fallback."""
from __future__ import annotations

import logging
import re
import time
from typing import Any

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
    ):
        self.primary_store = primary_store
        self.fallback_store = fallback_store or MemoryDiscoveryStore()
        self.enabled = enabled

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
            return await self.primary_store.observe(metadata, now=timestamp)
        except Exception as exc:
            log.warning("redis discovery unavailable; using memory fallback (%s)", type(exc).__name__)
            return await self.fallback_store.observe(metadata, now=timestamp)

    async def list_endpoints(self, host: str) -> list[dict[str, Any]]:
        safe_host = str(host or "").strip().lower()
        if not safe_host or not re.fullmatch(r"[a-z0-9.-]{1,253}", safe_host):
            return []
        try:
            return await self.primary_store.list_endpoints(safe_host)
        except Exception as exc:
            log.warning("redis discovery read unavailable; using memory fallback (%s)", type(exc).__name__)
            return await self.fallback_store.list_endpoints(safe_host)

    async def summary(self, host: str) -> dict[str, Any]:
        endpoints = await self.list_endpoints(host)
        return {
            "host": host.lower(),
            "endpoint_count": len(endpoints),
            "request_count": sum(item["count"] for item in endpoints),
            "new_endpoint_count": sum(bool(item["signals"].get("new_endpoint")) for item in endpoints),
            "new_method_count": sum(bool(item["signals"].get("new_method_on_known_path")) for item in endpoints),
        }
