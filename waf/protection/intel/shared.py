"""Shared Threat Intelligence — opt-in feed client.

When SHARED_INTEL_OPT_IN=true:
  - lookup/report via local Redis
  - pull_feed() GETs SHARED_INTEL_FEED_URL (JSON list of signals) if configured

Feed JSON format (array):
  [{"kind":"ja3|uri_pattern|body_hash|ip_rep","value":"...","score":70}, ...]
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

log = logging.getLogger("wsp.intel.shared")


@dataclass
class SharedSignal:
    kind: str
    value: str
    score: int = 50
    source: str = "shared"
    first_seen: float = field(default_factory=time.time)
    hits: int = 1


class SharedIntel:
    def __init__(self, redis, opt_in: bool = False, feed_url: str = "") -> None:
        self.redis = redis
        self.opt_in = opt_in
        self.feed_url = feed_url.rstrip("/") if feed_url else ""
        self._prefix = "wsp:shared:"

    def _key(self, kind: str, value: str) -> str:
        return f"{self._prefix}{kind}:{hashlib.sha256(value.encode()).hexdigest()[:32]}"

    async def lookup(self, kind: str, value: str) -> SharedSignal | None:
        if not self.opt_in or not value:
            return None
        try:
            data = await self.redis.hgetall(self._key(kind, value))
            if not data:
                return None
            return SharedSignal(
                kind=kind,
                value=value,
                score=int(data.get("score", 50)),
                source=data.get("source", "shared"),
                first_seen=float(data.get("first_seen", time.time())),
                hits=int(data.get("hits", 1)),
            )
        except Exception as exc:
            log.debug("shared lookup failed: %s", exc)
            return None

    async def report_block(
        self,
        kind: str,
        value: str,
        score: int = 70,
        meta: dict[str, Any] | None = None,
    ) -> None:
        if not self.opt_in or not value:
            return
        key = self._key(kind, value)
        try:
            pipe = self.redis.pipeline()
            pipe.hset(key, mapping={
                "score": str(min(int(score), 100)),
                "source": "local",
                "first_seen": str(time.time()),
                "hits": "1",
            })
            pipe.expire(key, 86400 * 7)
            await pipe.execute()
        except Exception as exc:
            log.debug("shared report failed: %s", exc)

    async def pull_feed(self) -> int:
        """Pull signals from SHARED_INTEL_FEED_URL into Redis. Returns count imported."""
        if not self.opt_in:
            log.info("Shared intel pull skipped (opt-in disabled)")
            return 0
        if not self.feed_url:
            log.info("Shared intel pull skipped (SHARED_INTEL_FEED_URL empty)")
            return 0
        count = 0
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(self.feed_url)
                resp.raise_for_status()
                payload = resp.json()
            items = payload if isinstance(payload, list) else payload.get("signals") or payload.get("items") or []
            for item in items:
                if not isinstance(item, dict):
                    continue
                kind = str(item.get("kind") or item.get("type") or "").strip()
                value = str(item.get("value") or item.get("indicator") or "").strip()
                if not kind or not value:
                    continue
                score = int(item.get("score") or 50)
                key = self._key(kind, value)
                pipe = self.redis.pipeline()
                pipe.hset(key, mapping={
                    "score": str(min(score, 100)),
                    "source": str(item.get("source") or "feed"),
                    "first_seen": str(item.get("first_seen") or time.time()),
                    "hits": str(item.get("hits") or 1),
                })
                pipe.expire(key, 86400 * 7)
                await pipe.execute()
                count += 1
            log.info("Shared intel pull imported %d signals from %s", count, self.feed_url)
        except Exception as exc:
            log.warning("Shared intel pull failed: %s", exc)
            return 0
        return count

    async def score_request(self, ja3: str = "", path: str = "", body_hash: str = "") -> int:
        if not self.opt_in:
            return 0
        total = 0
        for kind, val in (("ja3", ja3), ("uri_pattern", path), ("body_hash", body_hash)):
            if not val:
                continue
            sig = await self.lookup(kind, val)
            if sig:
                total += sig.score // 2
        return min(total, 100)
