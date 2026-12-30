# WSP PRIME v5 security operations

## Automatic temporary IP bans

The existing YAML rule engine remains responsible for attack detection and the
existing risk pipeline makes the enforcement decision. In `MODE=enforce`, a
blocked request whose risk score meets `AUTO_BAN_RISK_THRESHOLD` receives a
temporary IP ban. The default threshold is 95 to limit collateral blocking;
repeat confirmed offenses multiply the configured base duration until the
maximum is reached. Automatic bans never become permanent.

Set `IP_ALLOWLIST_CIDRS` to a comma-separated list of IPv4/IPv6 addresses or
networks that must not receive automatic bans or rate-limit actions. Existing
administrator-managed exact-IP allowlist entries also take precedence.
Allowlisting does not bypass WAF inspection or tenant-specific blocks, and an
administrator-managed exact-IP block overrides the CIDR allowlist. Review and
configure this list carefully.

The authenticated `GET /admin/iplist/temporary-bans` endpoint lists current
automatic bans and their expiry. `GET /admin/iplist` and the existing
`POST /admin/iplist/allow`, `/block`, and `/remove` endpoints remain available.
`/block` creates an administrator-approved persistent block; `/remove` removes
it and clears active temporary bans and their escalation counters for that IP.
All administrative endpoints require `X-Admin-Token`.

Configuration:

| Variable | Default | Meaning |
|---|---:|---|
| `ENABLE_AUTO_BAN` | `true` | Enable automatic bans for enforced, high-risk blocks |
| `AUTO_BAN_RISK_THRESHOLD` | `95` | Minimum risk score for automatic ban |
| `AUTO_BAN_BASE_SECONDS` | `300` | First automatic ban duration |
| `AUTO_BAN_MAX_SECONDS` | `86400` | Maximum temporary ban duration |
| `AUTO_BAN_ESCALATION_FACTOR` | `4` | Multiplier for repeated offenses |
| `IP_ALLOWLIST_CIDRS` | empty | IPv4/IPv6 allowlisted addresses or networks |

Trusted proxy resolution remains controlled separately by `TRUSTED_PROXY_CIDRS`.
Forwarded client addresses are used only when the direct peer is trusted. A
malformed or overlong forwarded chain falls back to the direct peer address.

## Offline policy replay

`POST /admin/policy/replay` evaluates up to 100 anonymized captures against the
currently loaded rules, the default v5 `ThresholdPolicy` baseline, and a
proposed policy. It returns baseline/legacy/proposed
Allow/Challenge/Block actions, changes, findings, and requests that may be
false positives (previously allowed but now challenged or blocked). The endpoint
does not proxy requests, contact configured origins, or retain capture data.

Request example:

```json
{
  "policy": {
    "policy_version": "candidate-1",
    "min_confidence": 0.85,
    "actions": {
      "CRITICAL": "block",
      "HIGH": "challenge",
      "MEDIUM": "allow",
      "LOW": "allow"
    }
  },
  "captures": [
    {
      "method": "GET",
      "path": "/search",
      "query": "q=sample",
      "headers": {"accept": "text/html"},
      "body": ""
    }
  ]
}
```

Anonymize captures before sending them. Credential-bearing headers (including
cookies and API keys) are rejected. Paths, queries, and bodies are inspected
in-memory but are not echoed or persisted in the replay report. Keep request
bodies within the configured replay bound.

## Rate limiting

The existing Redis-backed per-IP limit remains active. Per-endpoint counting is
controlled by `RATE_LIMIT_PER_ENDPOINT`; optional API-key counting can be enabled
with `RATE_LIMIT_PER_API_KEY`, `API_KEY_HEADER`, and
`RATE_LIMIT_API_KEY_PER_MIN`. API-key values are SHA-256 hashed before use as
Redis keys. Control-plane login/signup endpoints retain their existing dedicated
IP and account limits.

## Limitations

This update adds escalation for confirmed high-risk WAF blocks; it does not
replace signature detection with a new classifier. Existing rate limiting is
Redis-backed and per-IP/per-path (and optionally per API key); it is not a
distributed behavioral model.
Policy replay operates on caller-supplied sanitized captures and the current
loaded YAML rule set; it is not a traffic recorder or production backend
replay. `possible_false_positive` is a review signal, not proof of a false
positive. Existing ML bot scoring is used only when its configured model is
enabled and loaded; no new ML capability is claimed here.

Before production rollout, use staging traffic, review the allowlist and ban
thresholds, confirm Redis persistence/availability settings, and run independent
penetration and load testing. The repository's development/RC status is
unchanged by these features.
