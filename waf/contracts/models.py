"""Versioned, privacy-conscious contracts for the WSP PRIME v5 pipeline."""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any
import hashlib, json, uuid

CONTRACT_VERSION = "1.0"

def utc_now() -> datetime:
    return datetime.now(timezone.utc)

class Action(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    CHALLENGE = "challenge"
    RATE_LIMIT = "rate_limit"

@dataclass(frozen=True, slots=True)
class CanonicalRequest:
    request_id: str
    tenant_id: str
    asset_id: str
    timestamp: datetime
    method: str
    normalized_path: str
    content_type: str | None = None
    body_size: int = 0
    body_digest: str | None = None
    normalized_headers: dict[str, str] = field(default_factory=dict)
    correlation_id: str | None = None
    schema_version: str = CONTRACT_VERSION

    def __post_init__(self) -> None:
        if not self.request_id or not self.tenant_id or not self.asset_id:
            raise ValueError("request_id, tenant_id and asset_id are required")
        if self.body_size < 0:
            raise ValueError("body_size cannot be negative")
        if not self.method or not self.normalized_path.startswith("/"):
            raise ValueError("method and absolute normalized_path are required")
        forbidden = {"authorization", "cookie", "set-cookie", "proxy-authorization"}
        if forbidden.intersection(k.lower() for k in self.normalized_headers):
            raise ValueError("credential-bearing headers must not enter CanonicalRequest")

    @classmethod
    def create(cls, *, tenant_id: str, asset_id: str, method: str,
               normalized_path: str, headers: dict[str, str] | None = None,
               body: bytes | None = None, content_type: str | None = None,
               correlation_id: str | None = None) -> "CanonicalRequest":
        allow = {"accept", "content-type", "user-agent", "x-requested-with"}
        safe_headers = {k.lower(): v[:512] for k, v in (headers or {}).items()
                        if k.lower() in allow}
        raw = body or b""
        return cls(request_id=str(uuid.uuid4()), tenant_id=tenant_id, asset_id=asset_id,
                   timestamp=utc_now(), method=method.upper(), normalized_path=normalized_path,
                   content_type=content_type, body_size=len(raw),
                   body_digest=hashlib.sha256(raw).hexdigest() if raw else None,
                   normalized_headers=safe_headers, correlation_id=correlation_id)

@dataclass(frozen=True, slots=True)
class DetectionFinding:
    request_id: str
    detector_id: str
    category: str
    severity: str
    confidence: float
    reason_code: str
    detector_version: str = "1"
    rule_id: str | None = None
    evidence_ref: str | None = None
    execution_time_ms: float = 0.0
    schema_version: str = CONTRACT_VERSION

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence must be between 0 and 1")
        if self.execution_time_ms < 0:
            raise ValueError("execution_time_ms cannot be negative")

@dataclass(frozen=True, slots=True)
class PolicyDecision:
    request_id: str
    action: Action
    policy_version: str
    reason_codes: tuple[str, ...] = ()
    contributing_findings: tuple[str, ...] = ()
    decision_latency_ms: float = 0.0
    fallback_state: str = "normal"
    schema_version: str = CONTRACT_VERSION

    def __post_init__(self) -> None:
        if self.decision_latency_ms < 0:
            raise ValueError("decision_latency_ms cannot be negative")

@dataclass(frozen=True, slots=True)
class SecurityEvent:
    tenant_id: str
    asset_id: str
    event_type: str
    severity: str
    correlation_id: str
    timestamp: datetime = field(default_factory=utc_now)
    finding_ids: tuple[str, ...] = ()
    decision_id: str | None = None
    retention_class: str = "security"
    redacted: bool = True
    schema_version: str = CONTRACT_VERSION

    def __post_init__(self) -> None:
        if not self.redacted:
            raise ValueError("SecurityEvent payloads must be redacted")

def stable_event_id(event: SecurityEvent) -> str:
    payload: dict[str, Any] = {"tenant": event.tenant_id, "asset": event.asset_id,
        "type": event.event_type, "correlation": event.correlation_id,
        "time": event.timestamp.isoformat()}
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
