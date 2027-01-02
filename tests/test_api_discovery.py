from __future__ import annotations

import asyncio
import json
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient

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
        self.removed = []

    async def eval(self, script, numkeys, *args):
        endpoint_index, endpoint_key, methods_key = args[:3]
        host, method, path, timestamp, content_type, status_class, ttl, endpoint_id, cap, prefix = args[3:]
        timestamp = int(timestamp)
        existing = self.values.get(endpoint_key)
        methods = self.sets.setdefault(methods_key, set())
        is_new = existing is None
        new_method = bool(methods) and method not in methods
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

    async def zrem(self, key, *members):
        self.removed.extend(members)
        target = self.sorted_sets.get(key, {})
        for member in members:
            target.pop(member, None)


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

    def test_short_reset_and_invitation_tokens_are_redacted(self):
        self.assertEqual(normalize_path("/password-reset/Ab12Cd34"), "/password-reset/{id}")
        self.assertEqual(normalize_path("/invite/ABCD1234"), "/invite/{id}")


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

    async def test_total_capacity_is_bounded_and_tenant_namespaces_are_isolated(self):
        store = MemoryDiscoveryStore(max_endpoints_per_host=10, max_total_endpoints=2)
        base = {"host": "same.example.com", "method": "GET", "content_type": "unknown"}
        now = int(time.time())
        tenant_a, tenant_b = "x" * 128 + "a", "x" * 128 + "b"
        await store.observe({**base, "tenant_id": tenant_a, "path_template": "/a"}, now=now)
        await store.observe({**base, "tenant_id": tenant_b, "path_template": "/b"}, now=now)
        self.assertEqual(len(store._lru), 2)
        self.assertEqual(len(await store.list_endpoints("same.example.com", tenant_a)), 1)
        self.assertEqual(len(await store.list_endpoints("same.example.com", tenant_b)), 1)
        await store.observe({**base, "tenant_id": "tenant-c", "path_template": "/c"}, now=now)
        self.assertLessEqual(len(store._lru), 2)

    async def test_eviction_cleans_path_method_index(self):
        store = MemoryDiscoveryStore(max_endpoints_per_host=1)
        now = int(time.time())
        await store.observe({
            "host": "api.example.com", "method": "GET", "path_template": "/resource",
        }, now=now)
        await store.observe({
            "host": "api.example.com", "method": "GET", "path_template": "/other",
        }, now=now + 1)
        signals = await store.observe({
            "host": "api.example.com", "method": "POST", "path_template": "/resource",
        }, now=now + 2)
        self.assertFalse(signals["new_method_on_known_path"])

    async def test_global_eviction_cleans_path_method_index(self):
        store = MemoryDiscoveryStore(max_endpoints_per_host=10, max_total_endpoints=1)
        now = int(time.time())
        await store.observe({
            "host": "one.example.com", "method": "GET", "path_template": "/resource",
        }, now=now)
        await store.observe({
            "host": "two.example.com", "method": "GET", "path_template": "/other",
        }, now=now + 1)
        signals = await store.observe({
            "host": "one.example.com", "method": "POST", "path_template": "/resource",
        }, now=now + 2)
        self.assertFalse(signals["new_method_on_known_path"])

    async def test_concurrent_observations_are_counted_without_lost_updates(self):
        store = MemoryDiscoveryStore(max_total_endpoints=10)
        now = int(time.time())
        metadata = {
            "host": "api.example.com", "method": "GET", "path_template": "/health",
        }
        await asyncio.gather(*(store.observe(metadata, now=now) for _ in range(200)))
        endpoints = await store.list_endpoints("api.example.com")
        self.assertEqual(endpoints[0]["count"], 200)

    async def test_ttl_expires_stale_endpoints(self):
        store = MemoryDiscoveryStore(ttl_seconds=10)
        await store.observe({
            "host": "api.example.com", "method": "GET", "path_template": "/health",
        }, now=100)
        self.assertEqual(await store.list_endpoints("api.example.com"), [])
        restarted = MemoryDiscoveryStore(ttl_seconds=10)
        self.assertEqual(await restarted.list_endpoints("api.example.com"), [])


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

    async def test_tenant_scoped_redis_keys_and_methods_are_isolated(self):
        redis = FakeRedis()
        store = RedisDiscoveryStore(redis, ttl_seconds=60, max_endpoints_per_host=10)
        for tenant, method in (("tenant-a", "GET"), ("tenant-b", "POST")):
            await store.observe({
                "host": "same.example.com", "tenant_id": tenant, "method": method,
                "path_template": "/resource", "content_type": "unknown",
                "status_class": "2xx",
            }, now=int(time.time()))
        self.assertNotEqual(
            store._host_id("same.example.com", "x" * 128 + "a"),
            store._host_id("same.example.com", "x" * 128 + "b"),
        )
        a = await store.list_endpoints("same.example.com", "tenant-a")
        b = await store.list_endpoints("same.example.com", "tenant-b")
        self.assertEqual([item["method"] for item in a], ["GET"])
        self.assertEqual([item["method"] for item in b], ["POST"])
        signals = await store.observe({
            "host": "same.example.com", "tenant_id": "tenant-a", "method": "POST",
            "path_template": "/resource", "content_type": "unknown", "status_class": "2xx",
        }, now=int(time.time()))
        self.assertTrue(signals["new_method_on_known_path"])


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    async def test_observe_normalizes_and_failover_uses_memory(self):
        class UnavailableStore:
            async def observe(self, metadata, *, now=None):
                raise ConnectionError("redis down")

            async def list_endpoints(self, host, tenant_id=""):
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

    async def test_primary_timeout_fails_over_to_memory(self):
        class SlowStore:
            async def observe(self, _metadata, *, now=None):
                await asyncio.Event().wait()

        fallback = MemoryDiscoveryStore()
        service = DiscoveryService(SlowStore(), fallback, primary_timeout_seconds=0.01)
        signals = await service.observe(
            {"host": "api.example.com", "method": "GET", "path": "/timeout"},
            {"status_code": 200},
        )
        self.assertTrue(signals["new_endpoint"])
        self.assertEqual(len(await fallback.list_endpoints("api.example.com")), 1)

    async def test_fallback_observations_remain_visible_after_redis_recovers(self):
        class RecoveringStore:
            def __init__(self):
                self.available = False
                self.data = MemoryDiscoveryStore()
                self.max_endpoints_per_host = 10

            async def observe(self, metadata, *, now=None):
                if not self.available:
                    raise ConnectionError("redis down")
                return await self.data.observe(metadata, now=now)

            async def list_endpoints(self, host, tenant_id=""):
                if not self.available:
                    raise ConnectionError("redis down")
                return await self.data.list_endpoints(host, tenant_id)

        primary = RecoveringStore()
        fallback = MemoryDiscoveryStore()
        on_error = Mock()
        on_fallback = Mock()
        service = DiscoveryService(
            primary, fallback, on_error=on_error, on_fallback=on_fallback,
        )
        request = {
            "host": "api.example.com", "tenant_id": "tenant-a",
            "method": "GET", "path": "/outage",
        }
        await service.observe(request, {"status_code": 200})
        primary.available = True
        await service.observe({**request, "path": "/recovered"}, {"status_code": 200})
        endpoints = await service.list_endpoints("api.example.com", "tenant-a")
        self.assertEqual({item["path_template"] for item in endpoints}, {"/outage", "/recovered"})
        self.assertEqual((await service.summary("api.example.com", "tenant-a"))["request_count"], 2)
        on_error.assert_called_once_with()
        on_fallback.assert_called_once_with()

    async def test_disabled_service_is_passive_and_does_not_write(self):
        store = MemoryDiscoveryStore()
        service = DiscoveryService(store, enabled=False)
        await service.observe({"host": "api.example.com"}, {"status_code": 200})
        self.assertEqual(await store.list_endpoints("api.example.com"), [])


class DiscoveryAdminAuthTests(unittest.IsolatedAsyncioTestCase):
    async def test_admin_inventory_denies_unauthenticated_user(self):
        from waf.control import api as control_api

        request = SimpleNamespace(
            app=SimpleNamespace(state=SimpleNamespace(redis=object())),
            cookies={},
        )
        with patch.object(control_api, "resolve_token", new=AsyncMock(return_value=None)):
            with self.assertRaises(HTTPException) as raised:
                await control_api.discovery_endpoints("api.example.com", request, None)
        self.assertEqual(raised.exception.status_code, 401)

    async def test_admin_inventory_rejects_other_tenants_host(self):
        from waf.control import api as control_api

        request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace()))
        other_tenant_domain = SimpleNamespace(tenant_id="tenant-b", verified=True)
        store = SimpleNamespace(domains={"api.example.com": other_tenant_domain})
        with (
            patch.object(control_api, "_require_user", new=AsyncMock(return_value={"org_id": "tenant-a"})),
            patch.object(control_api, "get_tenant_store", return_value=store),
        ):
            with self.assertRaises(HTTPException) as raised:
                await control_api.discovery_endpoints("api.example.com", request, None)
        self.assertEqual(raised.exception.status_code, 404)

    async def test_verified_inventory_reads_only_authenticated_tenant_namespace(self):
        from waf.control import api as control_api

        service = SimpleNamespace(list_endpoints=AsyncMock(return_value=[]))
        request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(discovery_service=service)))
        binding = SimpleNamespace(tenant_id="tenant-a", verified=True, feature_flags={})
        store = SimpleNamespace(domains={"api.example.com": binding})
        with (
            patch.object(control_api, "_require_user", new=AsyncMock(return_value={"org_id": "tenant-a"})),
            patch.object(control_api, "get_tenant_store", return_value=store),
            patch.object(control_api.settings, "discovery_enabled", True),
        ):
            response = await control_api.discovery_endpoints("api.example.com", request, None)
        self.assertEqual(response["endpoints"], [])
        service.list_endpoints.assert_awaited_once_with("api.example.com", "tenant-a")

    async def test_unverified_domain_cannot_read_inventory(self):
        from waf.control import api as control_api

        request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace()))
        unverified_domain = SimpleNamespace(tenant_id="tenant-a", verified=False)
        store = SimpleNamespace(domains={"api.example.com": unverified_domain})
        with (
            patch.object(control_api, "_require_user", new=AsyncMock(return_value={"org_id": "tenant-a"})),
            patch.object(control_api, "get_tenant_store", return_value=store),
        ):
            with self.assertRaises(HTTPException) as raised:
                await control_api.discovery_endpoints("api.example.com", request, None)
        self.assertEqual(raised.exception.status_code, 404)

    async def test_discovery_admin_routes_enforce_auth_and_tenant_scope_over_http(self):
        from waf.control import api as control_api

        app = FastAPI()
        app.include_router(control_api.router)
        app.state.redis = object()
        service = SimpleNamespace(
            list_endpoints=AsyncMock(return_value=[]),
            summary=AsyncMock(return_value={
                "host": "api.example.com", "endpoint_count": 0, "request_count": 0,
                "new_endpoint_count": 0, "new_method_count": 0,
            }),
        )
        app.state.discovery_service = service
        binding = SimpleNamespace(tenant_id="tenant-a", verified=True, feature_flags={})
        tenant_store = SimpleNamespace(domains={"api.example.com": binding})
        paths = (
            "/cp/domains/api.example.com/discovery/endpoints",
            "/cp/domains/api.example.com/discovery/summary",
        )

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            with (
                patch.object(control_api, "get_tenant_store", return_value=tenant_store),
                patch.object(control_api.settings, "discovery_enabled", True),
            ):
                for path in paths:
                    with patch.object(control_api, "resolve_token", new=AsyncMock(return_value=None)):
                        self.assertEqual((await client.get(path)).status_code, 401)
                    with patch.object(
                        control_api, "resolve_token",
                        new=AsyncMock(return_value={"org_id": "tenant-b"}),
                    ):
                        self.assertEqual(
                            (await client.get(path, headers={"Authorization": "Bearer valid"})).status_code,
                            404,
                        )
                    with patch.object(
                        control_api, "resolve_token",
                        new=AsyncMock(return_value={"org_id": "tenant-a"}),
                    ):
                        self.assertEqual(
                            (await client.get(path, headers={"Authorization": "Bearer valid"})).status_code,
                            200,
                        )
        service.list_endpoints.assert_awaited_with("api.example.com", "tenant-a")
        service.summary.assert_awaited_with("api.example.com", "tenant-a")


class ProxyFailOpenTests(unittest.IsolatedAsyncioTestCase):
    async def test_discovery_does_not_block_or_change_forwarded_request_or_origin_response(self):
        from waf import main
        import httpx

        started = asyncio.Event()
        release = asyncio.Event()

        class SlowDiscovery:
            async def observe(self, *_args, **_kwargs):
                started.set()
                await release.wait()
                raise RuntimeError("discovery backend failed")

        upstream = httpx.Response(201, content=b"origin-response", headers={"content-type": "text/plain"})
        client_request = AsyncMock(return_value=upstream)
        with (
            patch.object(main, "http_client", SimpleNamespace(request=client_request)),
            patch.object(main, "discovery_service", SlowDiscovery()),
            patch.object(main.settings, "origin_url", "http://origin.example"),
            patch.object(main.settings, "enable_response_inspect", False),
            patch.object(main, "_finish", new=AsyncMock()),
        ):
            response = await main._forward(
                SimpleNamespace(method="GET"), "health", "", b"", {}, "request-id", "127.0.0.1",
                {"risk_score": 0}, time.perf_counter(), discovery_meta={"host": "api.example.com"},
            )
            await asyncio.wait_for(started.wait(), timeout=0.1)
            self.assertEqual(response.status_code, 201)
            self.assertEqual(response.body, b"origin-response")
            self.assertEqual(client_request.await_args.args[:2], ("GET", "http://origin.example/health"))
            self.assertEqual(client_request.await_args.kwargs["content"], b"")
            release.set()
            await asyncio.gather(*tuple(main._discovery_tasks), return_exceptions=True)
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.body, b"origin-response")

    async def test_background_observation_queue_has_a_hard_limit(self):
        from waf import main

        started = asyncio.Event()
        release = asyncio.Event()

        class SlowDiscovery:
            async def observe(self, *_args, **_kwargs):
                started.set()
                await release.wait()

        with (
            patch.object(main, "discovery_service", SlowDiscovery()),
            patch.object(main, "_DISCOVERY_MAX_PENDING", 1),
        ):
            initial_tasks = set(main._discovery_tasks)
            main._schedule_discovery({"host": "api.example.com"}, 200)
            main._schedule_discovery({"host": "api.example.com"}, 200)
            self.assertLessEqual(len(main._discovery_tasks - initial_tasks), 1)
            await asyncio.wait_for(started.wait(), timeout=0.1)
            release.set()
            await asyncio.gather(
                *(main._discovery_tasks - initial_tasks), return_exceptions=True,
            )


if __name__ == "__main__":
    unittest.main()
