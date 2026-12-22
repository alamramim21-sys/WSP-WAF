"""Spamhaus integration — DNSBL (ZEN) + DROP/EDROP list fetch."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
from dataclasses import dataclass, field
from typing import Optional

import httpx
from redis.asyncio import Redis

log = logging.getLogger("wsp.intel.spamhaus")

DROP_URL = "https://www.spamhaus.org/drop/drop.txt"
EDROP_URL = "https://www.spamhaus.org/drop/edrop.txt"
DROP_KEY = "wsp:spamhaus:drop"  # Redis set of CIDRs as strings
DNSBL_CACHE = "wsp:spamhaus:dnsbl:"


@dataclass
class SpamhausResult:
    listed: bool = False
    sources: list[str] = field(default_factory=list)
    raw_score: int = 0


def _reverse_ipv4(ip: str) -> Optional[str]:
    try:
        parts = ipaddress.ip_address(ip)
        if parts.version != 4:
            return None  # ZEN classic is IPv4; SBL/XBL for v6 differs
        return ".".join(reversed(ip.split(".")))
    except ValueError:
        return None


class SpamhausClient:
    def __init__(self, redis: Redis, enable_dnsbl: bool = True, enable_drop: bool = True):
        self.redis = redis
        self.enable_dnsbl = enable_dnsbl
        self.enable_drop = enable_drop

    async def check(self, ip: str) -> SpamhausResult:
        r = SpamhausResult()
        if not ip or ip in ("127.0.0.1", "::1", "unknown"):
            return r

        if self.enable_drop:
            try:
                # Check membership: we store individual IPs expanded from small nets OR check CIDR in process
                if await self.redis.sismember(DROP_KEY, ip):
                    r.listed = True
                    r.sources.append("spamhaus-drop")
                    r.raw_score += 50
                else:
                    # CIDR match via cached list of networks
                    nets = await self.redis.smembers(DROP_KEY + ":cidrs")
                    try:
                        addr = ipaddress.ip_address(ip)
                        for cidr in nets:
                            try:
                                if addr in ipaddress.ip_network(cidr, strict=False):
                                    r.listed = True
                                    r.sources.append("spamhaus-drop-cidr")
                                    r.raw_score += 50
                                    break
                            except ValueError:
                                continue
                    except ValueError:
                        pass
            except Exception as exc:
                log.debug("drop check: %s", exc)

        if self.enable_dnsbl:
            rev = _reverse_ipv4(ip)
            if rev:
                cache_key = f"{DNSBL_CACHE}{ip}"
                try:
                    cached = await self.redis.get(cache_key)
                    if cached is not None:
                        if cached != "0":
                            r.listed = True
                            r.sources.append(f"spamhaus-zen:{cached}")
                            r.raw_score = max(r.raw_score, 45)
                        return r
                except Exception:
                    pass

                listed_code = await self._dnsbl_lookup(rev)
                try:
                    await self.redis.setex(cache_key, 3600, listed_code or "0")
                except Exception:
                    pass
                if listed_code:
                    r.listed = True
                    r.sources.append(f"spamhaus-zen:{listed_code}")
                    r.raw_score = max(r.raw_score, 45)
        return r

    async def _dnsbl_lookup(self, rev: str) -> Optional[str]:
        """Query zen.spamhaus.org — returns return code string or None."""
        query = f"{rev}.zen.spamhaus.org"

        def _resolve() -> Optional[str]:
            try:
                answers = socket.getaddrinfo(query, None, socket.AF_INET)
                for a in answers:
                    ip = a[4][0]
                    # 127.0.0.2-11 are listing codes
                    if ip.startswith("127.0.0."):
                        return ip
            except socket.gaierror:
                return None
            except Exception:
                return None
            return None

        loop = asyncio.get_event_loop()
        try:
            return await asyncio.wait_for(loop.run_in_executor(None, _resolve), timeout=2.0)
        except Exception:
            return None

    async def refresh_drop_lists(self) -> dict:
        """Fetch DROP + EDROP and store CIDRs in Redis."""
        cidrs: set[str] = set()
        for url in (DROP_URL, EDROP_URL):
            try:
                async with httpx.AsyncClient(timeout=30.0) as client:
                    resp = await client.get(url)
                    resp.raise_for_status()
                    for line in resp.text.splitlines():
                        line = line.strip()
                        if not line or line.startswith(";"):
                            continue
                        # format: cidr ; SBL...
                        cidr = line.split(";")[0].strip()
                        if cidr:
                            cidrs.add(cidr)
            except Exception as exc:
                log.warning("Spamhaus list fetch %s: %s", url, exc)

        await self.redis.delete(DROP_KEY + ":cidrs")
        if cidrs:
            chunk = list(cidrs)
            for i in range(0, len(chunk), 200):
                await self.redis.sadd(DROP_KEY + ":cidrs", *chunk[i:i + 200])
            await self.redis.expire(DROP_KEY + ":cidrs", 86400 * 2)
        log.info("Spamhaus DROP/EDROP loaded: %d cidrs", len(cidrs))
        return {"cidrs": len(cidrs)}
