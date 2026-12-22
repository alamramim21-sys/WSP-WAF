"""Run the v5 policy boundary beside the legacy WAF without enforcing it."""
from __future__ import annotations

from typing import Any

from waf.contracts.models import Action, CanonicalRequest
from waf.detection.base import DetectionContext, RuleEngineDetector
from waf.policy.decision import ThresholdPolicy


def evaluate_shadow_policy(
    *,
    request_id: str,
    tenant_id: str,
    asset_id: str,
    method: str,
    normalized_path: str,
    headers: dict[str, str],
    body: bytes,
    content_type: str | None,
    correlation_id: str | None,
    engine_result: Any,
    legacy_verdict: str,
) -> dict[str, Any]:
    """Return a privacy-minimal v5 comparison; never changes the legacy verdict."""
    canonical = CanonicalRequest.create(
        tenant_id=tenant_id or "default",
        asset_id=asset_id or "default",
        method=method,
        normalized_path=normalized_path if normalized_path.startswith("/") else "/",
        headers=headers,
        body=body,
        content_type=content_type,
        correlation_id=correlation_id,
    )
    detector = RuleEngineDetector(engine=None)
    context = DetectionContext(
        request_id=canonical.request_id,
        method=canonical.method,
        path=canonical.normalized_path,
        metadata={"rule_decision": engine_result},
    )
    findings = detector.inspect(context)
    policy_decision = ThresholdPolicy().decide(canonical.request_id, findings)

    legacy_action = Action.BLOCK if str(legacy_verdict).upper() == "BLOCK" else Action.ALLOW
    mismatch = legacy_action is not policy_decision.action
    severity_counts: dict[str, int] = {}
    for finding in findings:
        severity = finding.severity.upper()
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

    return {
        "enabled": True,
        "policy_version": policy_decision.policy_version,
        "action": policy_decision.action.value,
        "legacy_action": legacy_action.value,
        "mismatch": mismatch,
        "finding_count": len(findings),
        "severity_counts": severity_counts,
        "reason_codes": list(policy_decision.reason_codes[:20]),
    }
