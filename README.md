# WSP PRIME v5.1.0-dev — Project AEGIS

**Modular self-hosted Web Application Firewall (WAF)**

This archive is an incremental v5 architecture development build based on the supplied v4 codebase and Project AEGIS migration blueprint. The existing v4 FastAPI request pipeline and YAML rule engine are preserved as the compatibility baseline.

## Current v5.1 development slice
- Versioned privacy-conscious request, finding, policy-decision and security-event contracts (`waf/contracts/`).
- Detector interface and compatibility adapter for the existing YAML rule engine (`waf/detection/`).
- Separate deterministic policy decision boundary (`waf/policy/`), now including validated configurable severity actions and confidence gating.
- Existing v4 protections, configuration, dashboard and deployment examples retained.

## Validation Status (Updated)

| Check | Result |
|-------|--------|
| **Unit / Integration tests** | **118 passed** |
| **production_ready_check.py** | **17 pass, 0 fail, 5 warn** (single-instance hardening OK) |
| **GoTestWAF** | **Score 100** (667/667 attacks blocked, 0/141 false positives) |
| **Shadow mode (3 days)** | **Zero false positives** observed |

This is still a **development / release-candidate** build, not a fully certified production release. Independent penetration testing and production-grade load testing on real hardware remain outstanding.

## Run tests
```bash
python -m pip install -r requirements.txt
PYTHONPATH=. pytest -q
```

Keep `MODE=shadow` during validation. Do not expose the control plane publicly without replacing secrets and restricting trusted proxy networks.

### v5 shadow policy observer

The v5 policy observer can run alongside the legacy WAF in `shadow` mode. It records
policy/legacy action comparisons but never changes enforcement. Configure it with
`ENABLE_V5_SHADOW_POLICY=true|false`; see `docs/V5_SHADOW_MODE.md` for rollout and
validation guidance.

### Automatic temporary bans and policy replay

High-risk requests blocked in enforce mode can receive escalating temporary IP
bans. Administrator allowlists take precedence; permanent blocks require an
administrator action. The authenticated `/admin/policy/replay` endpoint compares
the current rules with a proposed policy using bounded, anonymized captures and
never sends replayed traffic to the origin. Configuration, endpoint details,
and limitations are documented in [`docs/WAF_FEATURES.md`](docs/WAF_FEATURES.md).

## Production hardening candidate

This RC adds fail-fast production configuration checks and a hardened single-instance Docker Compose profile.

Quick offline check:
```bash
PYTHONPATH=. python scripts/production_ready_check.py
```

See `docs/PRODUCTION_HARDENING_RC1.md` for full deployment steps and known limitations.

## GoTestWAF benchmark (GitHub Actions)

Two workflows ship in `.github/workflows/`. Both start `docker-compose.test.yml` (WAF + Redis + a dummy origin) and scan only that local stack. Never scan third-party sites.

- `gotestwaf.yml` runs pytest, then a GoTestWAF scan with `CHALLENGE_ENABLED=false` (rule engine only).
- `gotestwaf-challenge.yml` runs the scan with `CHALLENGE_ENABLED=true`.

Run either from **Actions > Run workflow**; reports are uploaded as artifacts. If you keep the project as a zip in the repository root, set the `ZIP:` line at the top of the workflow to the zip's exact file name. Locally: `bash scripts/gotestwaf.sh`.

### Latest results (wallarm/gotestwaf, project `wsp-prime-v5`, MODE=enforce)

| Run | Overall | True positives blocked | False positives |
|---|---|---|---|
| Challenge off | 100 | 667 / 667 | 0 / 141 |
| Challenge on | 100 | 667 / 667 | 0 / 141 |

8 tests per run are "unresolved" (CRLF, mail-injection and API non-CRUD cases that returned 404/400) and are not counted in the score.

These numbers come from one benchmark and the rules were tuned against it, so treat them as a regression baseline, not proof of security. Load testing on production-sized hardware and an independent penetration test are still outstanding.

### Bugs found by the first scan (fixed in this build)
- The proxy read the path through `request.url.path`, which truncates at the first `#`, so payloads such as `/<!--#exec cmd=ls -->` were only inspected up to `/<!--`. It now uses the decoded ASGI path (`_req_path`).
- The multipart parser skipped parts that used bare LF line endings, so their content was never inspected. It now accepts CRLF and LF and inspects unparseable parts as raw text.
- Regression tests: `tests/test_gotestwaf_regressions.py`. A test that patched the wrong `get_engine` (`tests/test_v51_admin_api.py`) was also fixed.

## Towards production
- `docs/GO_LIVE_CHECKLIST.md` - staged rollout (shadow, gradual block, operations) and known gaps.
- `.github/workflows/loadtest.yml` - runs `scripts/loadtest/loadtest.py` (clean, mixed and attack traffic) against the test stack and uploads the results. Numbers from a CI runner are indicative only; repeat on production-sized hardware.
- `deploy/monitoring/` - Prometheus scrape config and alert rules (down, block rate, latency, upstream latency, saturation). See the header of `docker-compose.monitoring.yml`.
