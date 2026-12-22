"""Deterministic policy decision boundary for WSP PRIME v5.1.

Policy evaluation is side-effect free. The default remains conservative: only
high-confidence CRITICAL findings are blocked unless an operator supplies a
validated policy profile. Live enforcement remains controlled by deployment mode.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, Mapping

from waf.contracts.models import Action, DetectionFinding, PolicyDecision


class PolicyEngine(Protocol):
    def decide(self, request_id: str, findings: list[DetectionFinding]) -> PolicyDecision: ...


_ORDER = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_ACTIONS = {"allow": Action.ALLOW, "block": Action.BLOCK,
            "challenge": Action.CHALLENGE, "rate_limit": Action.RATE_LIMIT}


@dataclass(frozen=True, slots=True)
class ThresholdPolicy:
    """Compatibility policy: block CRITICAL findings only."""
    policy_version: str = "v5-baseline-1"
    block_severity: str = "CRITICAL"

    def decide(self, request_id: str, findings: list[DetectionFinding]) -> PolicyDecision:
        threshold = _ORDER.get(self.block_severity.upper())
        if threshold is None:
            raise ValueError("block_severity must be LOW, MEDIUM, HIGH, or CRITICAL")
        blocking = [f for f in findings
                    if _ORDER.get(f.severity.upper(), 0) >= threshold]
        return PolicyDecision(
            request_id=request_id,
            action=Action.BLOCK if blocking else Action.ALLOW,
            policy_version=self.policy_version,
            reason_codes=tuple(f.reason_code for f in blocking[:50]),
            contributing_findings=tuple((f.rule_id or f.detector_id) for f in blocking[:50]),
        )


@dataclass(frozen=True, slots=True)
class ConfigurablePolicy:
    """Validated severity-to-action mapping with confidence gating.

    `actions` maps severity names to actions. More severe matching findings
    win; equal-severity findings use the strongest action. Unknown severities
    are ignored (fail-safe from accidental blocking).
    """
    actions: tuple[tuple[str, Action], ...] = (
        ("CRITICAL", Action.BLOCK),
        ("HIGH", Action.CHALLENGE),
        ("MEDIUM", Action.ALLOW),
        ("LOW", Action.ALLOW),
    )
    min_confidence: float = 0.0
    policy_version: str = "v5-policy-1"

    def __post_init__(self) -> None:
        if not 0.0 <= self.min_confidence <= 1.0:
            raise ValueError("min_confidence must be between 0 and 1")
        seen = set()
        for severity, action in self.actions:
            key = severity.upper()
            if key not in _ORDER or key == "NONE" or key in seen:
                raise ValueError(f"invalid or duplicate severity: {severity}")
            if not isinstance(action, Action):
                raise ValueError(f"invalid action for {severity}")
            seen.add(key)
        if not self.policy_version or len(self.policy_version) > 80:
            raise ValueError("policy_version must contain 1..80 characters")

    @classmethod
    def from_mapping(cls, data: Mapping[str, object]) -> "ConfigurablePolicy":
        raw_actions = data.get("actions", {
            "CRITICAL": "block", "HIGH": "challenge",
            "MEDIUM": "allow", "LOW": "allow",
        })
        if not isinstance(raw_actions, Mapping):
            raise ValueError("actions must be a mapping")
        parsed = []
        for severity, action in raw_actions.items():
            key = str(severity).upper()
            act = _ACTIONS.get(str(action).lower())
            if act is None:
                raise ValueError(f"unsupported policy action: {action}")
            parsed.append((key, act))
        return cls(
            actions=tuple(parsed),
            min_confidence=float(data.get("min_confidence", 0.0)),
            policy_version=str(data.get("policy_version", "v5-policy-1")),
        )

    def decide(self, request_id: str, findings: list[DetectionFinding]) -> PolicyDecision:
        action_map = {severity.upper(): action for severity, action in self.actions}
        eligible = [f for f in findings
                    if f.confidence >= self.min_confidence
                    and f.severity.upper() in action_map]
        if not eligible:
            return PolicyDecision(request_id=request_id, action=Action.ALLOW,
                                  policy_version=self.policy_version)
        # Highest severity is primary; for ties, BLOCK > CHALLENGE > RATE_LIMIT > ALLOW.
        action_rank = {Action.ALLOW: 0, Action.RATE_LIMIT: 1,
                       Action.CHALLENGE: 2, Action.BLOCK: 3}
        top_severity = max(_ORDER[f.severity.upper()] for f in eligible)
        selected = [f for f in eligible if _ORDER[f.severity.upper()] == top_severity]
        action = max((action_map[f.severity.upper()] for f in selected),
                     key=lambda item: action_rank[item])
        return PolicyDecision(
            request_id=request_id,
            action=action,
            policy_version=self.policy_version,
            reason_codes=tuple(f.reason_code for f in selected[:50]),
            contributing_findings=tuple((f.rule_id or f.detector_id) for f in selected[:50]),
        )
