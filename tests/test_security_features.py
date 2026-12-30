from __future__ import annotations

import asyncio
import unittest
import time
from types import SimpleNamespace
from unittest.mock import patch

from waf.engine.rules import init_engine
from waf.policy.decision import ConfigurablePolicy
from waf.policy.replay import replay_captures
from waf.protection.bot import score_bot
from waf.protection.client_ip import resolve_client_ip
from waf.protection.ratelimit import IPManager, RateLimiter, ban_duration, should_auto_ban
from waf.protection.structural import check_structural


class FakeRedis:
    def __init__(self):
        self.values = {}
        self.expiry = {}
        self.sets = {}
        self.sorted_sets = {}

    async def incr(self, key):
        self.values[key] = int(self.values.get(key, 0)) + 1
        return self.values[key]

    async def expire(self, key, seconds):
        self.expiry[key] = time.time() + seconds
        return True

    async def setex(self, key, seconds, value):
        self.values[key] = value
        self.expiry[key] = time.time() + seconds
        return True

    async def exists(self, key):
        if self.expiry.get(key, float("inf")) <= time.time():
            self.values.pop(key, None)
        return int(key in self.values)

    async def get(self, key):
        if self.expiry.get(key, float("inf")) <= time.time():
            self.values.pop(key, None)
        return self.values.get(key)

    async def delete(self, *keys):
        for item in keys:
            self.values.pop(item, None)

    async def eval(self, script, numkeys, *args):
        if numkeys == 1:
            key, ttl = args
            count = await self.incr(key)
            if count == 1:
                await self.expire(key, int(ttl))
            return count
        offense_key, ban_key, index_key = args[:3]
        ttl, base, maximum, factor, identity = map(str, args[3:])
        offenses = await self.incr(offense_key)
        if offenses == 1:
            await self.expire(offense_key, int(ttl))
        duration = int(base)
        for _ in range(min(offenses - 1, 32)):
            duration = min(int(maximum), duration * int(factor))
            if duration == int(maximum):
                break
        await self.setex(ban_key, duration, "1")
        self.sorted_sets.setdefault(index_key, {})[identity] = int(time.time()) + duration
        return duration

    async def zremrangebyscore(self, key, minimum, maximum):
        max_score = float(maximum) if maximum != "+inf" else float("inf")
        self.sorted_sets[key] = {
            member: score for member, score in self.sorted_sets.get(key, {}).items()
            if score > max_score
        }
        return 0

    async def zadd(self, key, values):
        self.sorted_sets.setdefault(key, {}).update(values)

    async def zrem(self, key, value):
        return int(self.sorted_sets.setdefault(key, {}).pop(value, None) is not None)

    async def zrangebyscore(self, key, minimum, maximum, start=0, num=None, withscores=False):
        now = int(minimum)
        rows = [(member, score) for member, score in self.sorted_sets.get(key, {}).items() if score >= now]
        rows.sort(key=lambda row: row[1])
        rows = rows[start:start + num] if num is not None else rows[start:]
        return rows if withscores else [member for member, _ in rows]

    async def sismember(self, key, value):
        return value in self.sets.get(key, set())

    async def sadd(self, key, value):
        self.sets.setdefault(key, set()).add(value)

    async def srem(self, key, value):
        self.sets.setdefault(key, set()).discard(value)


class ClientIPTests(unittest.TestCase):
    def test_trusted_proxy_chain_uses_rightmost_untrusted_address(self):
        self.assertEqual(
            resolve_client_ip(
                "10.0.0.2", "198.51.100.10, 10.0.0.1",
                "10.0.0.0/8",
            ),
            "198.51.100.10",
        )

    def test_untrusted_peer_and_malformed_forwarded_chain_cannot_spoof_ip(self):
        self.assertEqual(
            resolve_client_ip("203.0.113.8", "198.51.100.1", "10.0.0.0/8"),
            "203.0.113.8",
        )
        self.assertEqual(
            resolve_client_ip("10.0.0.2", "198.51.100.1,invalid", "10.0.0.0/8"),
            "10.0.0.2",
        )
        self.assertEqual(
            resolve_client_ip("10.0.0.2", "198.51.100.1, ,10.0.0.1", "10.0.0.0/8"),
            "10.0.0.2",
        )

    def test_ipv6_forwarded_client(self):
        self.assertEqual(
            resolve_client_ip("2001:db8::2", "2001:4860:4860::8888", "2001:db8::/32"),
            "2001:4860:4860::8888",
        )


class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = init_engine(
            "config", 3, 50, ["core", "crs", "wordpress", "laravel", "api"]
        )

    def detect(self, path="/", query="", body="", content_type=""):
        headers = {"content-type": content_type} if content_type else {}
        return self.engine.evaluate(
            "POST" if body else "GET", path, query, headers, body, set(), 10, 10,
        )

    def test_existing_rules_detect_attack_families(self):
        cases = [
            (self.detect(query="q=1+UNION+SELECT+password+FROM+users"), "SQLI-UNION-SELECT"),
            (self.detect(body="q=<script>alert(1)</script>",
                         content_type="application/x-www-form-urlencoded"), "XSS-SCRIPT-TAG"),
            (self.detect(path="/../../etc/passwd"), "LFI-TRAVERSAL"),
            (self.detect(body="cmd=;id", content_type="application/x-www-form-urlencoded"),
             "RCE-CMDI"),
            (self.detect(body="url=http://127.0.0.1/admin",
                         content_type="application/x-www-form-urlencoded"), "SSRF-INTERNAL-HOST"),
        ]
        for result, rule_id in cases:
            with self.subTest(rule_id=rule_id):
                self.assertIn(rule_id, {match.rule_id for match in result.matches})
                self.assertEqual(result.verdict, "BLOCK")

    def test_clean_search_is_not_blocked(self):
        result = self.detect(path="/search", query="category=books")
        self.assertEqual(result.verdict, "ALLOW")
        self.assertEqual(result.matches, [])

    def test_structural_smuggling_and_scanner_bot_signals(self):
        structural = check_structural(
            "POST", "/upload", "", {
                "content-length": "4", "transfer-encoding": "chunked",
            }, b"test",
            max_body=1024, max_headers=80, max_header_value=8192,
            max_path=2048, max_query=4096,
            allowed_methods={"GET", "POST"}, allowed_content_types=set(),
        )
        self.assertEqual(structural.reason, "smuggling-cl-te")
        self.assertTrue(structural.block)
        bot = score_bot("GET", {"user-agent": "sqlmap/1.7", "accept": "*/*"}, "/")
        self.assertIn("tool-like-ua", bot.signals)


class BanTests(unittest.IsolatedAsyncioTestCase):
    async def test_rate_limit_buckets_are_independent(self):
        limiter = RateLimiter(FakeRedis())
        self.assertEqual(await limiter.count("client"), 1)
        self.assertEqual(await limiter.count("client"), 2)
        self.assertEqual(await limiter.count("client:path:abc"), 1)

    async def test_repeat_offenses_escalate_but_never_exceed_temporary_cap(self):
        redis = FakeRedis()
        limiter = RateLimiter(redis)
        durations = [
            await limiter.record_attack("192.0.2.9", 60, 300, 4)
            for _ in range(5)
        ]
        self.assertEqual(durations, [60, 240, 300, 300, 300])
        self.assertTrue(await limiter.is_banned("192.0.2.9"))
        self.assertEqual((await limiter.active_bans())[0]["ip"], "192.0.2.9")

    async def test_concurrent_repeat_offenses_keep_monotonic_ban_duration(self):
        redis = FakeRedis()
        limiter = RateLimiter(redis)
        durations = await asyncio.gather(*[
            limiter.record_attack("198.51.100.4", 30, 600, 2)
            for _ in range(8)
        ])
        self.assertEqual(sorted(durations), [30, 60, 120, 240, 480, 600, 600, 600])
        self.assertEqual(await redis.get("wsp:ban:198.51.100.4"), "1")

    async def test_temporary_ban_expires(self):
        redis = FakeRedis()
        limiter = RateLimiter(redis)
        with patch("waf.protection.ratelimit.time.time", return_value=100):
            await limiter.record_attack("203.0.113.4", 5, 30)
            self.assertTrue(await limiter.is_banned("203.0.113.4"))
        with patch("waf.protection.ratelimit.time.time", return_value=106):
            self.assertFalse(await limiter.is_banned("203.0.113.4"))
            self.assertEqual(await limiter.active_bans(), [])

    async def test_manual_unban_clears_active_ban_and_escalation_history(self):
        redis = FakeRedis()
        limiter = RateLimiter(redis)
        await limiter.record_attack("192.0.2.11", 30, 600)
        await limiter.unban("192.0.2.11")
        self.assertFalse(await limiter.is_banned("192.0.2.11"))
        self.assertEqual(await redis.get("wsp:attackoffense:192.0.2.11"), None)
        self.assertEqual(await limiter.active_bans(), [])

    async def test_allowlisted_ipv4_and_ipv6_networks_bypass_dynamic_blocks(self):
        redis = FakeRedis()
        manager = IPManager(redis)
        self.assertIs(
            await manager.opinion("192.0.2.15", "192.0.2.0/24,2001:db8::/32"),
            True,
        )
        self.assertIs(
            await manager.opinion("2001:db8::5", "192.0.2.0/24,2001:db8::/32"),
            True,
        )

    async def test_manual_ipv6_lists_normalize_equivalent_address_forms(self):
        manager = IPManager(FakeRedis())
        await manager.add_block("2001:0db8:0000:0000:0000:0000:0000:0005")
        self.assertIs(await manager.opinion("2001:db8::5"), False)

    async def test_administrator_block_overrides_configured_cidr_allowlist(self):
        manager = IPManager(FakeRedis())
        await manager.add_block("192.0.2.9")
        self.assertIs(await manager.opinion("192.0.2.9", "192.0.2.0/24"), False)

    def test_ban_duration_rejects_invalid_configuration(self):
        with self.assertRaises(ValueError):
            ban_duration(0, 60, 300)
        with self.assertRaises(ValueError):
            ban_duration(1, 0, 300)

    def test_auto_ban_requires_enforced_block_and_non_allowlisted_ip(self):
        args = dict(
            enabled=True, verdict="BLOCK", mode="enforce", risk_score=95,
            risk_threshold=95, allowlisted=False,
        )
        self.assertTrue(should_auto_ban(**args))
        self.assertFalse(should_auto_ban(**{**args, "allowlisted": True}))
        self.assertFalse(should_auto_ban(**{**args, "mode": "shadow"}))
        self.assertFalse(should_auto_ban(**{**args, "verdict": "CHALLENGE"}))
        self.assertFalse(should_auto_ban(**{**args, "risk_score": 94}))


class ReplayTests(unittest.TestCase):
    def test_replay_compares_actions_without_returning_capture_content(self):
        match = SimpleNamespace(
            tags=["sqli"], severity="HIGH", score=8, rule_id="SQLI-TEST",
        )

        class FakeEngine:
            def evaluate(self, *args, **kwargs):
                return SimpleNamespace(verdict="ALLOW", matches=[match])

        results = replay_captures(
            FakeEngine(),
            [{"method": "POST", "path": "/search", "body": "private-value"}],
            ConfigurablePolicy.from_mapping({"actions": {"HIGH": "block"}}),
            max_body_bytes=1024,
        )
        self.assertEqual(results[0]["old_action"], "allow")
        self.assertEqual(results[0]["legacy_action"], "allow")
        self.assertEqual(results[0]["proposed_action"], "block")
        self.assertTrue(results[0]["possible_false_positive"])
        self.assertNotIn("private-value", repr(results))

    def test_replay_rejects_credential_headers(self):
        with self.assertRaisesRegex(ValueError, "credential-bearing"):
            replay_captures(
                object(),
                [{"path": "/", "headers": {"Authorization": "Bearer secret"}}],
                ConfigurablePolicy(),
                max_body_bytes=1024,
            )

    def test_replay_enforces_body_limit(self):
        with self.assertRaisesRegex(ValueError, "exceeds the replay limit"):
            replay_captures(
                object(),
                [{"path": "/", "body": "x" * 20}],
                ConfigurablePolicy(),
                max_body_bytes=10,
            )


if __name__ == "__main__":
    unittest.main()
