from __future__ import annotations

import ipaddress
import time
from typing import Optional
from redis.asyncio import Redis


def ban_duration(offenses: int, base_seconds: int, max_seconds: int, escalation_factor: int = 4) -> int:
    """Return a bounded temporary-ban duration; permanent bans remain administrator-only."""
    if (
        offenses < 1 or base_seconds < 1 or max_seconds < base_seconds
        or escalation_factor < 1
    ):
        raise ValueError("ban parameters must be positive")
    duration = base_seconds
    for _ in range(min(offenses - 1, 32)):
        duration = min(max_seconds, duration * escalation_factor)
        if duration == max_seconds:
            break
    return min(duration, max_seconds)


def should_auto_ban(
    *,
    enabled: bool,
    verdict: str,
    mode: str,
    risk_score: int,
    risk_threshold: int,
    allowlisted: bool,
) -> bool:
    return (
        enabled
        and verdict.upper() == "BLOCK"
        and mode.lower() == "enforce"
        and risk_score >= risk_threshold
        and not allowlisted
    )


class RateLimiter:
    SCRIPT = """
    local n = redis.call('INCR', KEYS[1])
    if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
    return n
    """
    ATTACK_SCRIPT = """
    local offenses = redis.call('INCR', KEYS[1])
    if offenses == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
    local duration = tonumber(ARGV[2])
    local maximum = tonumber(ARGV[3])
    local factor = tonumber(ARGV[4])
    for i = 2, math.min(offenses, 33) do
        duration = math.min(maximum, duration * factor)
        if duration == maximum then break end
    end
    local now = tonumber(redis.call('TIME')[1])
    redis.call('SET', KEYS[2], '1', 'EX', duration)
    redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now)
    redis.call('ZADD', KEYS[3], now + duration, ARGV[5])
    return duration
    """

    def __init__(self, redis: Redis):
        self.redis = redis

    async def count(self, key: str, window: int = 60) -> int:
        bucket = int(time.time() // window)
        return int(await self.redis.eval(self.SCRIPT, 1, f"wsp:rl:{key}:{bucket}", str(window * 2)))

    async def is_banned(self, identity: str) -> bool:
        return bool(await self.redis.exists(f"wsp:ban:{identity}"))

    async def ban(self, identity: str, seconds: int) -> None:
        await self.redis.setex(f"wsp:ban:{identity}", seconds, "1")

    async def record_violation(self, identity: str, ban_after: int, ban_seconds: int) -> bool:
        key = f"wsp:viol:{identity}"
        n = await self.redis.incr(key)
        if n == 1:
            await self.redis.expire(key, 3600)
        if n >= ban_after:
            await self.record_attack(identity, ban_seconds, max(ban_seconds, 86_400))
            await self.redis.delete(key)
            return True
        return False

    async def record_attack(
        self,
        identity: str,
        base_seconds: int,
        max_seconds: int,
        escalation_factor: int = 4,
    ) -> int:
        """Apply an escalating temporary ban and retain a bounded active-ban index."""
        if base_seconds < 1 or max_seconds < base_seconds or escalation_factor < 1:
            raise ValueError("invalid automatic ban configuration")
        return int(await self.redis.eval(
            self.ATTACK_SCRIPT,
            3,
            f"wsp:attackoffense:{identity}",
            f"wsp:ban:{identity}",
            "wsp:ban:index",
            str(30 * 24 * 3600),
            str(base_seconds),
            str(max_seconds),
            str(escalation_factor),
            identity,
        ))

    async def active_bans(self, limit: int = 200) -> list[dict[str, int | str]]:
        """List currently active automatic bans, earliest expiry first."""
        now = int(time.time())
        index_key = "wsp:ban:index"
        await self.redis.zremrangebyscore(index_key, "-inf", now)
        entries = await self.redis.zrangebyscore(
            index_key, now, "+inf", start=0, num=max(1, min(limit, 500)), withscores=True
        )
        return [
            {"ip": str(identity), "expires_at": int(expiry), "remaining_seconds": max(0, int(expiry) - now)}
            for identity, expiry in entries
        ]

    async def unban(self, identity: str, *, reset_history: bool = True) -> None:
        """Manually unblock an address and optionally clear its escalation counters."""
        keys = [f"wsp:ban:{identity}"]
        if reset_history:
            keys.extend((f"wsp:attackoffense:{identity}", f"wsp:viol:{identity}"))
        await self.redis.delete(*keys)
        await self.redis.zrem("wsp:ban:index", identity)

    async def adaptive_limit(self, base: int, client_ip: str) -> int:
        viol = await self.redis.get(f"wsp:viol:{client_ip}")
        if viol and int(viol) >= 2:
            return max(10, base // 3)
        return base


class IPManager:
    def __init__(self, redis: Redis):
        self.redis = redis

    async def opinion(self, ip: str, allowlist_cidrs: str = "") -> Optional[bool]:
        try:
            ip = str(ipaddress.ip_address(ip))
            address = ipaddress.ip_address(ip)
        except ValueError:
            address = None
        if await self.redis.sismember("wsp:allowlist", ip):
            return True
        if await self.redis.sismember("wsp:blocklist", ip):
            return False
        if address is not None and any(address in network for network in self._parse_networks(allowlist_cidrs)):
            return True
        return None

    @staticmethod
    def _parse_networks(value: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        from .client_ip import parse_networks
        return parse_networks(value)

    async def add_allow(self, ip: str) -> None:
        ip = str(ipaddress.ip_address(ip))
        await self.redis.sadd("wsp:allowlist", ip)
        await self.redis.srem("wsp:blocklist", ip)

    async def add_block(self, ip: str) -> None:
        ip = str(ipaddress.ip_address(ip))
        await self.redis.sadd("wsp:blocklist", ip)
        await self.redis.srem("wsp:allowlist", ip)

    async def remove(self, ip: str) -> None:
        ip = str(ipaddress.ip_address(ip))
        await self.redis.srem("wsp:allowlist", ip)
        await self.redis.srem("wsp:blocklist", ip)

    async def lists(self) -> dict:
        return {
            "allowlist": sorted(await self.redis.smembers("wsp:allowlist")),
            "blocklist": sorted(await self.redis.smembers("wsp:blocklist")),
        }
