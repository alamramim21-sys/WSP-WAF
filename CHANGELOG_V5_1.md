# WSP PRIME v5.1.0-dev

## Production-readiness tooling
- Added `loadtest.yml` workflow, `deploy/monitoring/` (Prometheus + alert rules) and `docs/GO_LIVE_CHECKLIST.md`. Not run end-to-end in the authoring environment (no network/Docker there).

## GoTestWAF round
- Fixed path inspection truncating at `#` (use decoded ASGI path via `_req_path`).
- Fixed multipart parser ignoring LF-only parts; unparseable parts are now inspected as raw text.
- Fixed `test_rule_inventory_is_paginated_and_filterable` (patched the wrong `get_engine`).
- Added GitHub Actions workflows `gotestwaf.yml` and `gotestwaf-challenge.yml`; `scripts/gotestwaf.sh` now uses `wallarm/gotestwaf`.
- Benchmark: GoTestWAF 100/100 (667/667 attacks blocked, 0/141 false positives) with challenge on and off. Single benchmark; not a security certification.

## Security-engineering improvements
- Added a validated, deterministic configurable policy evaluator with confidence gating.
- Added severity-to-action policy profiles (`allow`, `challenge`, `rate_limit`, `block`).
- Added a sample policy profile and regression tests for precedence, confidence gates and invalid configuration.
- Preserved the legacy `ThresholdPolicy` interface and conservative CRITICAL-only baseline for compatibility.
- Existing live enforcement remains deployment-mode controlled; use observe/shadow mode before any enforcement rollout.

## Scope boundary
This development update does not add a global edge network, CDN, Anycast, managed DDoS scrubbing,
or independent penetration-test certification. It must be tested in staging with representative traffic.
