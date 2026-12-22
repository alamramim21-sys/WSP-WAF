"""Live AbuseIPDB API client with Redis cache."""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Optional

import httpx
from redis.asyncio import Redis

log = logging.getLogger("wsp.intel.abuseipdb")

CACHE_PREFIX = "wsp:abuseipdb:"
DEFAULT_TTL = 3600  # 1 hour


@dataclass
class AbuseResult:
    listed: bool = False
    abuse_confidence: int = 0
    total_reports: int = 0
    is_whitelisted: bool = False
    country: str = ""
    isp: str = ""
    usage_type: str = ""
    raw_score: int = 0  # 0-100 contribution
    source: str = "abuseipdb"


class AbuseIPDBClient:
    def __init__(self, redis: Redis, api_key: str, min_confidence: int = 50, ttl: int = DEFAULT_TTL):
        self.redis = redis
        self.api_key = api_key
        self.min_confidence = min_confidence
        self.ttl = ttl
        self.base = "https://api.abuseipdb.com/api/v2"

    async def check(self, ip: str) -> AbuseResult:
        r = AbuseResult()
        if not self.api_key or not ip or ip in ("127.0.0.1", "::1", "unknown"):
            return r

        cache_key = f"{CACHE_PREFIX}{ip}"
        try:
            cached = await self.redis.get(cache_key)
            if cached:
                # format: conf|reports|wl|country|isp|usage
                parts = cached.split("|")
                if len(parts) >= 6:
                    conf = int(parts[0])
                    reports = int(parts[1])
                    wl = parts[2] == "1"
                    r.abuse_confidence = conf
                    r.total_reports = reports
                    r.is_whitelisted = wl
                    r.country = parts[3]
                    r.isp = parts[4]
                    r.usage_type = parts[5]
                    r.listed = (not wl) and conf >= self.min_confidence
                    r.raw_score = min(100, conf) if r.listed else (conf // 3)
                    return r
        except Exception:
            pass

        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(
                    f"{self.base}/check",
                    params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""},
                    headers={"Key": self.api_key, "Accept": "application/json"},
                )
                if resp.status_code == 429:
                    log.warning("AbuseIPDB rate limited")
                    return r
                if resp.status_code != 200:
                    log.warning("AbuseIPDB status %s", resp.status_code)
                    return r
                data = resp.json().get("data") or {}
                conf = int(data.get("abuseConfidenceScore") or 0)
                reports = int(data.get("totalReports") or 0)
                wl = bool(data.get("isWhitelisted"))
                country = str(data.get("countryCode") or "")
                isp = str(data.get("isp") or "")[:80]
                usage = str(data.get("usageType") or "")[:40]
                r.abuse_confidence = conf
                r.total_reports = reports
                r.is_whitelisted = wl
                r.country = country
                r.isp = isp
                r.usage_type = usage
                r.listed = (not wl) and conf >= self.min_confidence
                r.raw_score = min(100, conf) if r.listed else (conf // 3 if conf else 0)
                try:
                    await self.redis.setex(
                        cache_key, self.ttl,
                        f"{conf}|{reports}|{1 if wl else 0}|{country}|{isp}|{usage}",
                    )
                except Exception:
                    pass
        except Exception as exc:
            log.warning("AbuseIPDB error: %s", exc)
        return r
