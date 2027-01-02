from __future__ import annotations

import json
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

from waf.discovery.memory_store import MemoryDiscoveryStore
from waf.discovery.normalizer import normalize_path
from waf.discovery.redaction import redact_fields, redact_metadata
from waf.discovery.redis_store import RedisDiscoveryStore
from waf.discovery.service import DiscoveryService


class FakeRedis:
    """Small Redis-shaped store to exercise the discovery Lua contract."""

    def __init__(self):
        self.values = {}
        self.sorted_sets = {}
        self.sets = {}
        self.expiries = {}

    async def eval(self, script, numkeys, *args):
        endpoint_index, endpoint_key, methods_key = args[:3]
        host, method, path, timestamp, content_type, status_class, ttl, endpoint_id, cap, prefix = args[3:]
        timestamp = int(timestamp)
        existing = self.values.get(endpoint_key)
        methods = self.sets.setdefault(methods_key, set())
        is_new = existing is None
        new_method = not is_new and bool(methods) and method not in methods
        if existing:
            item = json.loads(existing)
        else:
            item = {
                "host": host, "method": method, "path_template": path,
                "count": 0, "first_seen": timestamp, "last_seen": timestamp,
                "content_types": {}, "status_classes": {}, "signals": {},
            }
        item["count"] += 1
        item["last_seen"] = timestamp
        counts = item["content_types"]
        if content_type in counts:
            counts[content_type] += 1
        elif len(counts) < 16:
            counts[content_type] = 1
        else:
            counts["other"] = counts.get("other", 0) + 1
        item["status_classes"][status_class] = item["status_classes"].get(status_class, 0) + 1
        if is_new:
            item["signals"]["new_endpoint"] = True
        if new_method:
            item["signals"]["new_method_on_known_path"] = True
        self.values[endpoint_key] = json.dumps(item)
        self.sets[methods_key].add(method)
        members = self.sorted_sets.setdefault(endpoint_index, {})
        members[endpoint_id] = item["count"]
        while len(members) > int(cap):
            remove_id = min(members, key=lambda member: (members[member], member))
            del members[remove_id]
            self.values.pop(prefix + remove_id, None)
        for key in (endpoint_key, methods_key, endpoint_index):
            self.expiries[key] = time.time() + int(ttl)
        return [int(is_new), int(new_method)]

    async def zrevrange(self, key, start, end):
        members = self.sorted_sets.get(key, {})
        ordered = sorted(members, key=lambda member: (-members[member], member))
        return ordered[start:end + 1]

    async def mget(self, keys):
        return [self.values.get(key) for key in keys]


class NormalizerTests(unittest.TestCase):
    def test_common_identifiers_and_pii_are_replaced(self):
        self.assertEqual(normalize_path("/users/123/orders/550e8400-e29b-41d4-a716-446655440000"),
                         "/users/{id}/orders/{id}")
        self.assertEqual(normalize_path("/users/alice@example.com"), "/users/{id}")
        self.assertEqual(normalize_path("/customers/+1-202-555-0199"), "/customers/{id}")

    def test_query_fragment_and_invalid_paths_are_not_retained(self):
        self.assertEqual(normalize_path("/api/v1?email=secret@example.com"), "/api/v1")
        self.assertEqual(normalize_path("https://example.com/secret"), "/")
        self.assertEqual(normalize_path("/" + "x" * 2049), "/")


class RedactionTests(unittest.TestCase):
    def test_discovery_metadata_is_allowlist_only(self):
        safe = redact_metadata({
            "host": "API.EXAMPLE.COM", "method": "post", "path_template": "/users/{id}",
            "content_type": "application/json; boundary=personal-data",
            "authorization": "Bearer secret", "password": "hunter2",
            "email": "alice@example.com", "body": "private request",
        })
        self.assertEqual(safe, {
            "host": "api.example.com", "method": "POST",
            "path_template": "/users/{id}", "content_type": "application/json",
        })
        self.assertNotIn("authorization", safe)
        self.assertNotIn("body", safe)

    def test_arbitrary_sensitive_fields_and_email_values_are_redacted(self):
        self.assertEqual(
            redact_fields({"api_key": "abc", "route": "/users", "contact": "a@b.example"}),
            {"route": "/users", "contact": "[redacted]"},
        )


class MemoryStoreTests(unittest.IsolatedAsyncioTestCase):
    async def test_observe_tracks_counts_types_status_and_new_method_signals(self):
        store = MemoryDiscoveryStore(ttl_seconds=100, max_endpoints_per_host=10)
        now = int(time.time())
        first = await store.observe({
            "host": "api.example.com", "method": "GET", "path_template": "/users/{id}",
            "content_type": "application/json", "status_class": "2xx",
        }, now=now)
        second = await store.observe({
            "host": "api.example.com", "method": "POST", "path_template": "/users/{id}",
            "content_type": "application/json", "status_class": "4xx",
        }, now=now + 1)
        self.assertEqual(first, {"new_endpoint": True, "new_method_on_known_path": False})
        self.assertEqual(second, {"new_endpoint": True, "new_method_on_known_path": True})
        endpoints = await store.list_endpoints("api.example.com")
        post = next(item for item in endpoints if item["method"] == "POST")
        self.assertEqual(post["status_classes"], {"4xx": 1})
        self.assertTrue(post["signals"]["new_method_on_known_path"])

    async def test_cap_evicts_least_frequent_and_hosts_are_isolated(self):
        store = MemoryDiscoveryStore(ttl_seconds=100, max_endpoints_per_host=2)
        base = {"host": "one.example.com", "method": "GET", "content_type": "unknown", "status_class": "2xx"}
        now = int(time.time())
        await store.observe({**base, "path_template": "/old"}, now=now)
        await store.observe({**base, "path_template": "/kept"}, now=now + 1)
        await store.observe({**base, "path_template": "/kept"}, now=now + 2)
        await store.observe({**base, "path_template": "/new"}, now=now + 3)
        one = await store.list_endpoints("one.example.com")
        self.assertEqual({item["path_template"] for item in one}, {"/kept", "/new"})
        self.assertEqual(await store.list_endpoints("two.example.com"), [])

    async def test_ttl_expires_stale_endpoints(self):
        store = MemoryDiscoveryStore(ttl_seconds=10)
        await store.observe({
            "host": "api.example.com", "method": "GET", "path_template": "/health",
        }, now=100)
        self.assertEqual(await store.list_endpoints("api.example.com"), [])


class RedisStoreTests(unittest.IsolatedAsyncioTestCase):
    async def test_redis_store_records_and_lists_host_scoped_inventory(self):
        redis = FakeRedis()
        store = RedisDiscoveryStore(redis, ttl_seconds=60, max_endpoints_per_host=10)
        metadata = {
            "host": "api.example.com", "method": "GET", "path_template": "/users/{id}",
            "content_type": "application/json", "status_class": "2xx",
            "cookie": "session-secret",
        }
        first = await store.observe(metadata, now=100)
        second = await store.observe({**metadata, "status_class": "5xx"}, now=101)
        self.assertTrue(first["new_endpoint"])
        self.assertFalse(second["new_endpoint"])
        items = await store.list_endpoints("api.example.com")
        self.assertEqual(items[0]["count"], 2)
        self.assertEqual(items[0]["status_classes"], {"2xx": 1, "5xx": 1})
        self.assertEqual(await store.list_endpoints("other.example.com"), [])


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    async def test_observe_normalizes_and_failover_uses_memory(self):
        class UnavailableStore:
            async def observe(self, metadata, *, now=None):
                raise ConnectionError("redis down")

            async def list_endpoints(self, host):
                raise ConnectionError("redis down")

        fallback = MemoryDiscoveryStore()
        service = DiscoveryService(UnavailableStore(), fallback)
        now = int(time.time())
        signals = await service.observe(
            {
                "host": "api.example.com", "method": "GET",
                "path": "/users/123", "content_type": "application/json",
                "authorization": "secret", "body": "private",
            },
            {"status_code": 200},
            now=now,
        )
        self.assertTrue(signals["new_endpoint"])
        endpoints = await service.list_endpoints("api.example.com")
        self.assertEqual(endpoints[0]["path_template"], "/users/{id}")
        self.assertEqual(endpoints[0]["status_classes"], {"2xx": 1})
        self.assertNotIn("private", repr(endpoints))
        self.assertEqual((await service.summary("api.example.com"))["request_count"], 1)

    async def test_disabled_service_is_passive_and_does_not_write(self):
        store = MemoryDiscoveryStore()
        service = DiscoveryService(store, enabled=False)
        await service.observe({"host": "api.example.com"}, {"status_code": 200})
        self.assertEqual(await store.list_endpoints("api.example.com"), [])


class DiscoveryAdminAuthTests(unittest.IsolatedAsyncioTestCase):
    async def test_admin_inventory_denies_unauthenticated_user(self):
        from waf.control import api as control_api

        request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace()))
        with patch.object(
            control_api, "_require_user",
            new=AsyncMock(side_effect=HTTPException(status_code=401, detail="unauthorized")),
        ):
            with self.assertRaises(HTTPException) as raised:
                await control_api.discovery_endpoints("api.example.com", request, None)
        self.assertEqual(raised.exception.status_code, 401)

    async def test_admin_inventory_rejects_other_tenants_host(self):
        from waf.control import api as control_api

        request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace()))
        other_tenant_domain = SimpleNamespace(tenant_id="tenant-b")
        store = SimpleNamespace(domains={"api.example.com": other_tenant_domain})
        with (
            patch.object(control_api, "_require_user", new=AsyncMock(return_value={"org_id": "tenant-a"})),
            patch.object(control_api, "get_tenant_store", return_value=store),
        ):
            with self.assertRaises(HTTPException) as raised:
                await control_api.discovery_endpoints("api.example.com", request, None)
        self.assertEqual(raised.exception.status_code, 404)


if __name__ == "__main__":
    unittest.main()
