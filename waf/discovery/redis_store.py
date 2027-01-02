"""Redis-backed endpoint inventory with atomic updates and per-host retention."""
from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from .models import EndpointKey, EndpointStats
from .redaction import redact_metadata


_OBSERVE_SCRIPT = """
local function table_size(t)
    local n = 0
    for _ in pairs(t) do n = n + 1 end
    return n
end
local existing = redis.call('GET', KEYS[2])
local is_new = existing == false
local method_count = redis.call('SCARD', KEYS[3])
local new_method = method_count > 0 and redis.call('SISMEMBER', KEYS[3], ARGV[2]) == 0
local item
if existing then
    item = cjson.decode(existing)
else
    item = {
        host = ARGV[1], method = ARGV[2], path_template = ARGV[3],
        count = 0, first_seen = tonumber(ARGV[4]), last_seen = tonumber(ARGV[4]),
        content_types = {}, status_classes = {}, signals = {}
    }
end
item.count = item.count + 1
item.last_seen = tonumber(ARGV[4])
local ct = ARGV[5]
if item.content_types[ct] then item.content_types[ct] = item.content_types[ct] + 1
elseif table_size(item.content_types) < 16 then item.content_types[ct] = 1
else item.content_types.other = (item.content_types.other or 0) + 1 end
local status = ARGV[6]
item.status_classes[status] = (item.status_classes[status] or 0) + 1
if is_new then item.signals.new_endpoint = true end
if new_method then item.signals.new_method_on_known_path = true end
redis.call('SET', KEYS[2], cjson.encode(item), 'EX', ARGV[7])
redis.call('SADD', KEYS[3], ARGV[2])
redis.call('EXPIRE', KEYS[3], ARGV[7])
redis.call('ZADD', KEYS[1], item.count, ARGV[8])
redis.call('EXPIRE', KEYS[1], ARGV[7])
local size = redis.call('ZCARD', KEYS[1])
local maximum = tonumber(ARGV[9])
if size > maximum then
    local excess = size - maximum
    local removed = redis.call('ZRANGE', KEYS[1], 0, excess - 1)
    for _, endpoint_id in ipairs(removed) do
        redis.call('DEL', ARGV[10] .. endpoint_id)
    end
    redis.call('ZREM', KEYS[1], unpack(removed))
end
return {is_new and 1 or 0, new_method and 1 or 0}
"""


class RedisDiscoveryStore:
    def __init__(self, redis, ttl_seconds: int = 86_400, max_endpoints_per_host: int = 500):
        self.redis = redis
        self.ttl_seconds = max(1, int(ttl_seconds))
        self.max_endpoints_per_host = max(1, int(max_endpoints_per_host))

    @staticmethod
    def _host_id(host: str, tenant_id: str = "") -> str:
        raw = "\0".join((str(tenant_id or ""), host.lower()))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @staticmethod
    def _endpoint_id(key: EndpointKey) -> str:
        return key.endpoint_id

    async def observe(self, metadata: dict[str, Any], *, now: int | None = None) -> dict[str, bool]:
        safe = redact_metadata(metadata)
        if not safe["host"]:
            return {"new_endpoint": False, "new_method_on_known_path": False}
        timestamp = int(time.time()) if now is None else int(now)
        key = EndpointKey(safe["host"], safe["method"], safe["path_template"])
        tenant_id = safe.get("tenant_id", "")
        host_id = self._host_id(key.host, tenant_id)
        endpoint_id = self._endpoint_id(key)
        path_id = hashlib.sha256(key.path_template.encode("utf-8")).hexdigest()
        base = f"wsp:discovery:{host_id}:"
        status_class = str(metadata.get("status_class") or "unknown")
        if status_class not in {"1xx", "2xx", "3xx", "4xx", "5xx"}:
            status_class = "unknown"
        result = await self.redis.eval(
            _OBSERVE_SCRIPT,
            3,
            base + "endpoints",
            base + "endpoint:" + endpoint_id,
            base + "path:" + path_id + ":methods",
            safe["host"],
            safe["method"],
            safe["path_template"],
            str(timestamp),
            safe["content_type"],
            status_class,
            str(self.ttl_seconds),
            endpoint_id,
            str(self.max_endpoints_per_host),
            base + "endpoint:",
        )
        return {
            "new_endpoint": bool(int(result[0])),
            "new_method_on_known_path": bool(int(result[1])),
        }

    async def list_endpoints(self, host: str, tenant_id: str = "") -> list[dict[str, Any]]:
        normalized_host = host.lower()
        base = f"wsp:discovery:{self._host_id(normalized_host, tenant_id)}:"
        endpoint_ids = await self.redis.zrevrange(base + "endpoints", 0, self.max_endpoints_per_host - 1)
        if not endpoint_ids:
            return []
        keys = [base + "endpoint:" + endpoint_id for endpoint_id in endpoint_ids]
        values = await self.redis.mget(keys)
        results = []
        for raw in values:
            if not raw:
                continue
            item = EndpointStats.from_dict(json.loads(raw))
            if item.key.host == normalized_host:
                results.append(item.as_dict())
        missing = [
            endpoint_id for endpoint_id, raw in zip(endpoint_ids, values) if not raw
        ]
        if missing:
            await self.redis.zrem(base + "endpoints", *missing)
        return results
