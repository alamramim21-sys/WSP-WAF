"""Scheduled feed updaters for Tor exit nodes and optional VPN/reputation lists.

Run as: python -m waf.jobs.feeds
Or call update_all() from a cron/k8s CronJob.
"""
from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path

import httpx
from redis.asyncio import Redis

log = logging.getLogger("wsp.feeds")

TOR_URL = "https://check.torproject.org/torbulkexitlist"
# Optional local files under data/lists/
LOCAL_TOR = Path("data/lists/tor_exit.txt")
LOCAL_VPN = Path("data/lists/vpn.txt")
LOCAL_REP = Path("data/lists/reputation.txt")


async def _load_lines_url(url: str) -> set[str]:
    ips: set[str] = set()
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            for line in resp.text.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    ips.add(line.split()[0])
    except Exception as exc:
        log.warning("feed fetch failed %s: %s", url, exc)
    return ips


def _load_lines_file(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    ips = set()
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            ips.add(line.split()[0])
    return ips


async def update_set(redis: Redis, key: str, ips: set[str]) -> int:
    if not ips:
        return 0
    pipe = redis.pipeline()
    await redis.delete(key)
    # sadd in chunks
    chunk = list(ips)
    for i in range(0, len(chunk), 500):
        await redis.sadd(key, *chunk[i:i + 500])
    await redis.expire(key, 86400 * 2)
    return len(ips)


async def update_all(redis_url: str | None = None) -> dict:
    redis_url = redis_url or os.environ.get("REDIS_URL", "redis://127.0.0.1:6379/0")
    redis = Redis.from_url(redis_url, decode_responses=True)
    stats = {}
    try:
        tor = await _load_lines_url(TOR_URL)
        tor |= _load_lines_file(LOCAL_TOR)
        stats["tor"] = await update_set(redis, "wsp:feed:tor", tor)

        vpn = _load_lines_file(LOCAL_VPN)
        stats["vpn"] = await update_set(redis, "wsp:feed:vpn", vpn)

        rep = _load_lines_file(LOCAL_REP)
        stats["reputation"] = await update_set(redis, "wsp:feed:reputation", rep)

        log.info("feeds updated: %s", stats)
        return stats
    finally:
        await redis.aclose()


def main():
    logging.basicConfig(level=logging.INFO)
    print(asyncio.run(update_all()))


if __name__ == "__main__":
    main()
