from __future__ import annotations
import json, time, uuid
from typing import Any
from redis.asyncio import Redis


class AuditLog:
    def __init__(self, redis: Redis, ttl: int = 86_400):
        self.redis = redis
        self.ttl = ttl

    async def record(self, decision: dict[str, Any]) -> str:
        rid = decision.get("request_id") or str(uuid.uuid4())
        decision["ts"] = int(time.time())
        decision["request_id"] = rid
        await self.redis.setex(f"wsp:audit:{rid}", self.ttl, json.dumps(decision, default=str))
        await self.redis.lpush("wsp:audit:index", rid)
        await self.redis.ltrim("wsp:audit:index", 0, 1999)
        return rid

    async def get(self, rid: str) -> dict | None:
        raw = await self.redis.get(f"wsp:audit:{rid}")
        return json.loads(raw) if raw else None

    async def recent(self, limit: int = 50) -> list[dict]:
        ids = await self.redis.lrange("wsp:audit:index", 0, limit - 1)
        out = []
        for rid in ids:
            d = await self.get(rid)
            if d:
                out.append(d)
        return out

    async def stats(self) -> dict:
        ids = await self.redis.lrange("wsp:audit:index", 0, 499)
        counts: dict[str, int] = {}
        for rid in ids:
            d = await self.get(rid)
            if not d:
                continue
            v = d.get("effective_verdict") or d.get("verdict") or "UNKNOWN"
            counts[v] = counts.get(v, 0) + 1
        return {"sample_size": len(ids), "by_verdict": counts}
