"""Multi-tenant domain → origin / rules / plan mapping."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Tenant:
    id: str
    name: str
    plan: str = "free"
    enabled: bool = True
    owners: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class DomainBinding:
    host: str
    tenant_id: str
    origin_url: str
    rulesets: list[str] = field(default_factory=lambda: ["core", "crs"])
    mode: str = "enforce"
    paranoia: int = 1
    ssl_mode: str = "auto"
    enabled: bool = True
    blocklist_ips: list[str] = field(default_factory=list)
    allowlist_ips: list[str] = field(default_factory=list)
    feature_flags: dict[str, bool] = field(default_factory=dict)
    # Ownership
    verified: bool = False
    verify_token: str = ""
    verify_method: str = "dns_txt"  # dns_txt


@dataclass
class OrgUser:
    email: str
    password_hash: str
    org_id: str
    role: str = "owner"
    enabled: bool = True
    # Account hardening (production)
    email_verified: bool = False
    email_verify_token: str = ""
    mfa_enabled: bool = False
    mfa_secret: str = ""  # base32 TOTP secret; empty when MFA off
    mfa_recovery_codes: list[str] = field(default_factory=list)
