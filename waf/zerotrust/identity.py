"""Identity-aware access — SPIFFE-like workload IDs + device posture hooks.

Validates:
  - X-Workload-Id / X-SPIFFE-ID headers (mTLS edge should set these)
  - Short-lived bearer (exp claim-style timestamp)
  - Optional device posture token from EDR connector
"""
from __future__ import annotations

import hmac
import hashlib
import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ZTResult:
    allow: bool = True
    score: int = 0
    signals: list[str] = field(default_factory=list)
    spiffe_id: str = ""


def verify_spiffe_header(headers: dict[str, str], allowed_trust_domains: list[str] | None = None) -> ZTResult:
    h = {k.lower(): v for k, v in headers.items()}
    r = ZTResult()
    spiffe = h.get("x-spiffe-id") or h.get("x-workload-id") or ""
    r.spiffe_id = spiffe
    if not spiffe:
        r.signals.append("no-workload-id")
        r.score += 10
        return r
    if not spiffe.startswith("spiffe://") and not spiffe.startswith("wsp://"):
        r.signals.append("malformed-workload-id")
        r.score += 30
        r.allow = False
        return r
    if allowed_trust_domains:
        ok = any(spiffe.startswith(f"spiffe://{td}/") or spiffe.startswith(f"wsp://{td}/") for td in allowed_trust_domains)
        if not ok:
            r.signals.append("untrusted-domain")
            r.score += 40
            r.allow = False
    # short-lived proof: X-Workload-Exp unix + HMAC optional
    exp = h.get("x-workload-exp")
    if exp:
        try:
            if int(exp) < int(time.time()):
                r.signals.append("workload-expired")
                r.score += 50
                r.allow = False
        except ValueError:
            r.signals.append("workload-exp-bad")
            r.score += 20
    return r


def verify_device_posture(headers: dict[str, str], shared_secret: str = "") -> ZTResult:
    """Edge/EDR injects X-Device-Posture: ok|risky|deny and optional HMAC."""
    r = ZTResult()
    h = {k.lower(): v for k, v in headers.items()}
    posture = (h.get("x-device-posture") or "unknown").lower()
    if posture == "deny":
        r.allow = False
        r.score = 90
        r.signals.append("device-posture-deny")
    elif posture == "risky":
        r.score = 40
        r.signals.append("device-posture-risky")
    elif posture == "ok":
        r.signals.append("device-posture-ok")
    else:
        r.score = 15
        r.signals.append("device-posture-unknown")
    sig = h.get("x-device-posture-sig", "")
    if shared_secret:
        # Secret configured → signature mandatory (prevents client spoof without edge HMAC)
        if not sig:
            r.allow = False
            r.score = max(r.score, 70)
            r.signals.append("device-posture-sig-missing")
        else:
            expect = hmac.new(shared_secret.encode(), posture.encode(), hashlib.sha256).hexdigest()[:32]
            if not hmac.compare_digest(expect, sig[:32]):
                r.allow = False
                r.score = max(r.score, 70)
                r.signals.append("device-posture-sig-bad")
    return r
