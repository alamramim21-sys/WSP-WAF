# Passive API discovery

WSP PRIME can passively inventory paths and methods observed for verified
domains. Discovery is opt-in globally with `DISCOVERY_ENABLED=false` by default.
It never participates in detection decisions and never blocks, challenges, or
changes a response.

## What is recorded

Each inventory entry is keyed by registered host, HTTP method, and normalized
path template. It tracks request count, first/last observation time, content
type counts, response status-class counts, and metadata flags for newly observed
endpoints or methods. Numeric IDs, UUIDs, email-like path values, phone-like values, long and
short mixed alphanumeric tokens, values below sensitive route segments, and
IDs under common resource path names are normalized to `{id}`. This remains
heuristic; application-specific identifiers should use explicit route
templates in a future integration. Queries and fragments are never stored.

The store does not capture request or response bodies, cookies, authorization
headers, API keys, passwords, or arbitrary request headers. Only the registered
domain, method, normalized path, content type, status class, timestamps, counts,
and boolean signals enter the inventory. Content type is reduced to its media
type; unsupported or malformed values become `other`.

## Storage and failure behavior

When `REDIS_URL` is configured, Redis stores the shared hot inventory with an
expiry per endpoint and per-tenant/domain endpoint cap. Tenant ID and host are
hashed together for Redis key namespaces. Redis evicts least-frequently
observed endpoints at the per-host cap; memory evicts the oldest endpoint and
also enforces a 10,000-endpoint total cap. If a Redis discovery operation fails
or times out, the process-local fallback is used. While the worker is alive,
its fallback inventory is merged with Redis results after Redis recovers; it
is not copied back to Redis and is lost on worker restart.

The reverse-proxy schedules discovery recording after an upstream response has
been received. It does not await the discovery task before returning the origin
response. Pending tasks are bounded to 256; excess observations are dropped and
counted. Primary Redis operations time out after 250 ms and fall back to memory.
Errors are logged and counted in metrics but do not affect WAF classification,
the rule engine, risk score, blocking, request forwarding, or origin
response body/status.
Only enabled, verified domain bindings are observed. An individual domain can
disable discovery with its existing `feature_flags.api_discovery: false`.

## Configuration

| Environment variable | Default | Description |
|---|---:|---|
| `DISCOVERY_ENABLED` | `false` | Enable passive discovery globally |
| `DISCOVERY_TTL_SEC` | `604800` | Retain endpoint records for 60 seconds to 365 days |
| `DISCOVERY_MAX_ENDPOINTS_PER_HOST` | `500` | Maximum inventory entries per host (1–100000) |

## Admin API

Both endpoints require the existing control-plane bearer session or
`wsp_cp_token` cookie. The requested host must exist in the authenticated
organization's verified domain bindings; cross-tenant, unverified, and unknown
hosts return 404. Client-supplied tenant IDs are not used.

```text
GET /cp/domains/{host}/discovery/endpoints
GET /cp/domains/{host}/discovery/summary
```

The endpoints/summary response includes whether global and per-host discovery
are enabled. Endpoint inventory is returned as dashboard-ready JSON. Discovery
does not infer authorization policy: observing an endpoint or method is not a
security finding and never changes enforcement.

## Limitations

Path templating is heuristic: application-specific slugs may remain literal,
and a static path segment beneath a common resource name may be treated as an
identifier. Redis availability is asynchronous best-effort, while fallback
memory is local to one process. This phase adds neither OpenAPI validation nor
dashboard UI, PostgreSQL persistence, request capture, or authorization
analysis.
