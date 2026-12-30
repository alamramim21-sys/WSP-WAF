"""Offline policy replay for bounded, anonymized request captures."""
from __future__ import annotations

import re
from typing import Any

from waf.detection.base import DetectionContext, RuleEngineDetector
from waf.policy.decision import ConfigurablePolicy, ThresholdPolicy


_SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key",
}


def replay_captures(
    engine: Any,
    captures: list[dict[str, Any]],
    policy: ConfigurablePolicy,
    *,
    max_body_bytes: int,
    anomaly_threshold: int = 10,
    critical_score: int = 10,
    paranoia_level: int | None = None,
) -> list[dict[str, Any]]:
    """Evaluate sanitized captures against loaded rules and a candidate policy.

    The function has no backend, Redis, or persistence dependency; capture content
    is only used in-memory and is never included in the returned report.
    """
    results = []
    total_body_bytes = 0
    detector = RuleEngineDetector(engine=None)

    for index, capture in enumerate(captures):
        if not isinstance(capture, dict):
            raise ValueError(f"capture {index} must be an object")
        method = str(capture.get("method", "GET")).upper()
        path = capture.get("path", "/")
        query = capture.get("query", "")
        raw_headers = capture.get("headers", {})
        body = capture.get("body", "")
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}:
            raise ValueError(f"capture {index} has an unsupported method")
        if not isinstance(path, str) or not path.startswith("/") or len(path) > 2048:
            raise ValueError(f"capture {index} path must be an absolute path of at most 2048 characters")
        if not isinstance(query, str) or len(query) > 4096:
            raise ValueError(f"capture {index} query must be a string of at most 4096 characters")
        if not isinstance(raw_headers, dict) or len(raw_headers) > 80:
            raise ValueError(f"capture {index} headers must be an object with at most 80 entries")
        headers = {}
        for name, value in raw_headers.items():
            if not isinstance(name, str) or not isinstance(value, str) or len(value) > 8192:
                raise ValueError(f"capture {index} contains an invalid header")
            name = name.lower()
            if len(name) > 128 or name in _SENSITIVE_HEADERS or re.search(
                r"(?:authorization|cookie|token|secret|api[-_]?key|password)", name
            ):
                raise ValueError(f"capture {index} must not include credential-bearing headers")
            headers[name] = value
        if not isinstance(body, str):
            raise ValueError(f"capture {index} body must be text")
        body_bytes = body.encode("utf-8")
        if len(body_bytes) > max_body_bytes:
            raise ValueError(f"capture {index} body exceeds the replay limit")
        total_body_bytes += len(body_bytes)
        if total_body_bytes > 1_000_000:
            raise ValueError("combined replay bodies exceed 1000000 bytes")

        content_type = headers.get("content-type", "")
        param_names: set[str] = set()
        try:
            from waf.parsers.body import parse_body
            parsed = parse_body(content_type, body_bytes, max_body_bytes)
            if parsed:
                param_names = set(parsed.params)
        except (ValueError, UnicodeError):
            pass

        legacy = engine.evaluate(
            method, path, query, headers, body, param_names,
            anomaly_threshold, critical_score, paranoia_level=paranoia_level,
        )
        findings = detector.inspect(DetectionContext(
            request_id=f"replay-{index}", method=method, path=path,
            query=query, headers=headers, body=body,
            metadata={"rule_decision": legacy},
        ))
        baseline = ThresholdPolicy().decide(f"replay-{index}", findings)
        proposed = policy.decide(f"replay-{index}", findings)
        old_action = baseline.action.value
        legacy_action = "block" if str(legacy.verdict).upper() == "BLOCK" else "allow"
        proposed_action = proposed.action.value
        if proposed_action == "rate_limit":
            proposed_action = "challenge"

        results.append({
            "capture_index": index,
            "old_action": old_action,
            "legacy_action": legacy_action,
            "proposed_action": proposed_action,
            "changed": old_action != proposed_action,
            "possible_false_positive": old_action == "allow" and proposed_action in {"challenge", "block"},
            "finding_count": len(findings),
            "reason_codes": list(proposed.reason_codes[:20]),
            "contributing_findings": list(proposed.contributing_findings[:20]),
        })

    return results
