"""Stable detector protocol and adapter for the existing YAML rule engine."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Protocol, Any
from waf.contracts.models import DetectionFinding

@dataclass(frozen=True, slots=True)
class DetectionContext:
    request_id: str
    method: str
    path: str
    query: str = ""
    headers: dict[str, str] | None = None
    body: str = ""
    metadata: dict[str, Any] | None = None

class Detector(Protocol):
    detector_id: str
    version: str
    def inspect(self, context: DetectionContext) -> list[DetectionFinding]: ...

class RuleEngineDetector:
    """Compatibility adapter for already-evaluated legacy rule decisions."""
    detector_id = "yaml-rule-engine"
    version = "1"
    def __init__(self, engine: Any):
        self.engine = engine
    def inspect(self, context: DetectionContext) -> list[DetectionFinding]:
        decision = (context.metadata or {}).get("rule_decision")
        if decision is None:
            return []
        findings = []
        for match in getattr(decision, "matches", []):
            tags = getattr(match, "tags", []) or ["rule"]
            findings.append(DetectionFinding(
                request_id=context.request_id, detector_id=self.detector_id,
                category=str(tags[0]), severity=str(getattr(match, "severity", "LOW")).upper(),
                confidence=min(1.0, max(0.0, float(getattr(match, "score", 0)) / 10.0)),
                reason_code=f"rule:{getattr(match, 'rule_id', 'unknown')}",
                rule_id=str(getattr(match, "rule_id", "")) or None))
        return findings
