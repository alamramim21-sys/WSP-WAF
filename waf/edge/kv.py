"""Edge KV — low-latency key/value on Redis with optional local L1 cache.

Self-hosted alternative surface to Cloudflare Workers KV / Durable Object storage.
Not a full DO runtime; provides fast shared state for edge functions.
"""
from __future__ import annotations

import json
import time
from typing import Any


class EdgeKV:
    def __init__(self, redis, namespace: str = "wsp:ekv", l1_ttl: float = 2.0) -> None:
        self.redis = redis
        self.ns = namespace
        self.l1_ttl = l1_ttl
        self._l1: dict[str, tuple[float, Any]] = {}

    def _k(self, key: str) -> str:
        return f"{self.ns}:{key}"

    async def get(self, key: str) -> Any | None:
        now = time.time()
        if key in self._l1:
            exp, val = self._l1[key]
            if now < exp:
                return val
            del self._l1[key]
        try:
            raw = await self.redis.get(self._k(key))
            if raw is None:
                return None
            val = json.loads(raw)
            self._l1[key] = (now + self.l1_ttl, val)
            return val
        except Exception:
            return None

    async def put(self, key: str, value: Any, ttl_seconds: int = 3600) -> None:
        raw = json.dumps(value)
        await self.redis.setex(self._k(key), max(1, ttl_seconds), raw)
        self._l1[key] = (time.time() + self.l1_ttl, value)

    async def delete(self, key: str) -> None:
        self._l1.pop(key, None)
        await self.redis.delete(self._k(key))
