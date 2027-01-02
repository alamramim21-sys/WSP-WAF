# Passive API discovery

WSP PRIME can passively inventory paths and methods observed for verified
domains. Discovery is opt-in globally with `DISCOVERY_ENABLED=false` by default.
It never participates in detection decisions and never blocks, challenges, or
changes a response.

## What is recorded

Each inventory entry is keyed by registered host, HTTP method, and normalized
path template. It tracks request count, first/last observation time, content
type counts, response status-class counts, and metadata flags for newly observed
endpoints or methods. Numeric IDs, UUIDs, email-like path values, phone-like
values, long tokens, and IDs under common resource path names are normalized to
`{id}`. Queries and fragments are never stored.

The store does not capture request or response bodies, cookies, authorization
headers, API keys, passwords, or arbitrary request headers. Only the registered
domain, method, normalized path, content type, status class, timestamps, counts,
and boolean signals enter the inventory. Content type is reduced to its media
type; unsupported or malformed values become `other`.

## Storage and failure behavior

When `REDIS_URL` is configured, Redis stores the shared hot inventory with an
expiry per endpoint and per-host endpoint cap. Least-frequently observed
endpoints are evicted first when a host reaches its cap. If a Redis discovery
operation fails, the process-local bounded memory store is used as a fallback.
That fallback is per worker and is lost on restart; it does not backfill old
Redis inventory.

The reverse-proxy schedules discovery recording after an upstream response has
been received. It does not await the discovery task before returning the origin
response. Errors are logged and counted in metrics but do not affect WAF
classification, the rule engine, risk score, blocking, or response body/status.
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
organization's domain bindings; cross-tenant and unknown hosts return 404.
Client-supplied tenant IDs are not used.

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
