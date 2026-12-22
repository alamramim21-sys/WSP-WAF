"""Per-tenant request + bandwidth metering (Redis monthly counters)."""
from __future__ import annotations

import time
from typing import Any


def _month_key() -> str:
    return time.strftime("%Y%m")


class Metering:
    def __init__(self, redis) -> None:
        self.redis = redis

    def _k(self, tenant_id: str, metric: str) -> str:
        return f"wsp:meter:{tenant_id}:{_month_key()}:{metric}"

    async def record(self, tenant_id: str, *, requests: int = 1, bytes_in: int = 0, bytes_out: int = 0, blocked: int = 0) -> None:
        if not tenant_id:
            return
        try:
            pipe = self.redis.pipeline()
            if requests:
                pipe.incrby(self._k(tenant_id, "requests"), requests)
            if bytes_in:
                pipe.incrby(self._k(tenant_id, "bytes_in"), bytes_in)
            if bytes_out:
                pipe.incrby(self._k(tenant_id, "bytes_out"), bytes_out)
            if blocked:
                pipe.incrby(self._k(tenant_id, "blocked"), blocked)
            # ~40 day expiry
            for m in ("requests", "bytes_in", "bytes_out", "blocked"):
                pipe.expire(self._k(tenant_id, m), 86400 * 40)
            await pipe.execute()
        except Exception:
            pass

    async def snapshot(self, tenant_id: str) -> dict[str, Any]:
        out = {"month": _month_key(), "tenant_id": tenant_id}
        for m in ("requests", "bytes_in", "bytes_out", "blocked"):
            try:
                v = await self.redis.get(self._k(tenant_id, m))
                out[m] = int(v or 0)
            except Exception:
                out[m] = 0
        return out
