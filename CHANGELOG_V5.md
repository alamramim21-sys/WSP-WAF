# WSP PRIME v5.0 development changelog

## 5.0.0-dev1 — Architecture foundation

- Added versioned, privacy-conscious request, finding, policy decision and security event contracts.
- Added a stable detector protocol and compatibility adapter for the existing YAML rule engine.
- Added a deterministic policy decision boundary for isolated evaluation.
- Preserved the v4 request pipeline and rule engine as the compatibility baseline; new contracts are not yet wired into live enforcement.
- Corrected stale v3 package version metadata.

## Not yet implemented

PostgreSQL tenant repositories, signed policy bundles, event broker, Digital Twin replay, model/agent gateway, autonomous canary rollout, global anycast edge and production XDP enforcement remain future milestones.

## v5.0-dev2 — Shadow policy observer

- Wired the v5 canonical-request/detection/policy boundary into the legacy request
  path for `shadow` mode only.
- Added `ENABLE_V5_SHADOW_POLICY` (default `true`) as an observer kill switch.
- Added compact mismatch telemetry; v5 policy output never changes legacy enforcement.
- Added shadow integration tests and rollout notes.


## 5.0.0-rc1 — Production hardening candidate

### Hardening updates in this archive
- PostgreSQL tenant store (`DATABASE_URL`) + YAML fallback + migration script
- Email verification + TOTP MFA (setup/confirm/disable/recovery codes)
- Opt-in v5 policy enforcement via `V5_POLICY_MODE=enforce`
- SMTP mail backend for email verification (console in dev; required smtp in prod)
- Image digests pinned for python/redis/postgres bases
- Load test SLO gate (`--slo`) and `scripts/security_smoke.py`
- Production compose postgres profile; pentest/capacity runbook; CI digest note

### Hardening updates in this archive
- Strengthened production validation: distinct high-entropy tokens, ORIGIN_URL checks, rejection of 0.0.0.0/0 proxy CIDRs, weak-secret heuristics.
- Atomic YAML writes for tenant/domain/user store.
- Hardened Dockerfile (non-root, healthcheck with token, proxy-headers).
- Production Compose: internal network, WAF healthcheck, Redis not published, CPU/mem reservations, security_opt.
- Added offline checklist: scripts/production_ready_check.py

## 5.0.0-rc1 — Production hardening candidate

- Added fail-fast production environment validation for secrets, authenticated Redis, fail-closed Redis behavior, trusted proxy CIDRs and safe logging.
- Protected production health and metrics endpoints with dedicated tokens and minimized health response details.
- Disabled public account signup by default; production startup refuses it until email verification is implemented.
- Fixed recursive control-plane validation wrappers.
- Added single-instance hardened Compose deployment and persistent tenant config volume.
- Added production deployment and known-limitations guide.
