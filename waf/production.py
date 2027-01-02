"""Fail-fast checks for production deployments.

These checks reduce unsafe defaults; they do not certify the application or
replace deployment-specific security review, penetration testing, or capacity
benchmarking.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from .protection.client_ip import parse_networks

_WEAK_SECRET_MARKERS = {
    "change-me",
    "changeme",
    "password",
    "secret",
    "admin",
    "token",
    "default",
    "example",
    "replace",
    "your-",
    "xxx",
    "123456",
    "test",
}


def _is_weak_secret(value: str) -> bool:
    v = str(value or "").strip()
    if len(v) < 32:
        return True
    lower = v.lower()
    if any(m in lower for m in _WEAK_SECRET_MARKERS):
        return True
    # Reject low-entropy looking values
    if len(set(v)) < 8:
        return True
    return False


def _tokens_are_distinct(*tokens: str) -> bool:
    cleaned = [str(t).strip() for t in tokens if t]
    return len(cleaned) == len(set(cleaned))


def validate_runtime_settings(settings) -> None:
    env = str(getattr(settings, "wsp_env", "development")).strip().lower()
    if env not in {"development", "staging", "production"}:
        raise RuntimeError("WSP_ENV must be development, staging, or production")
    if not 60 <= int(getattr(settings, "discovery_ttl_sec", 604_800)) <= 365 * 24 * 3600:
        raise RuntimeError("DISCOVERY_TTL_SEC must be between 60 and 31536000")
    if not 1 <= int(getattr(settings, "discovery_max_endpoints_per_host", 500)) <= 100_000:
        raise RuntimeError("DISCOVERY_MAX_ENDPOINTS_PER_HOST must be between 1 and 100000")
    try:
        parse_networks(str(getattr(settings, "ip_allowlist_cidrs", "") or ""))
    except ValueError as exc:
        raise RuntimeError("IP_ALLOWLIST_CIDRS contains an invalid network") from exc
    ban_threshold = int(getattr(settings, "auto_ban_risk_threshold", 95))
    ban_base = int(getattr(settings, "auto_ban_base_seconds", 300))
    ban_max = int(getattr(settings, "auto_ban_max_seconds", 86_400))
    ban_factor = int(getattr(settings, "auto_ban_escalation_factor", 4))
    if not 1 <= ban_threshold <= 100:
        raise RuntimeError("AUTO_BAN_RISK_THRESHOLD must be between 1 and 100")
    if not 1 <= ban_base <= ban_max <= 7 * 24 * 3600:
        raise RuntimeError("automatic ban durations must satisfy 1 <= base <= max <= 7 days")
    if not 2 <= ban_factor <= 10:
        raise RuntimeError("AUTO_BAN_ESCALATION_FACTOR must be between 2 and 10")
    if not 1 <= int(getattr(settings, "ban_after_violations", 5)) <= 100:
        raise RuntimeError("BAN_AFTER_VIOLATIONS must be between 1 and 100")
    if not 1 <= int(getattr(settings, "ban_seconds", 300)) <= 7 * 24 * 3600:
        raise RuntimeError("BAN_SECONDS must be between 1 and 604800")
    if env != "production":
        return

    admin = str(getattr(settings, "admin_token", "") or "")
    health = str(getattr(settings, "health_token", "") or "")
    metrics = str(getattr(settings, "metrics_token", "") or "")

    required_secrets = {
        "ADMIN_TOKEN": admin,
        "HEALTH_TOKEN": health,
        "METRICS_TOKEN": metrics,
    }
    for name, value in required_secrets.items():
        if _is_weak_secret(value):
            raise RuntimeError(
                f"{name} must be a unique high-entropy secret of at least 32 characters "
                "(generate with: openssl rand -hex 32)"
            )

    if not _tokens_are_distinct(admin, health, metrics):
        raise RuntimeError(
            "ADMIN_TOKEN, HEALTH_TOKEN and METRICS_TOKEN must be independent secrets"
        )

    if str(getattr(settings, "redis_fail_policy", "")).lower() != "fail_closed":
        raise RuntimeError("REDIS_FAIL_POLICY must be fail_closed in production")

    redis = urlsplit(str(getattr(settings, "redis_url", "")))
    if redis.scheme not in {"redis", "rediss"}:
        raise RuntimeError("REDIS_URL must use redis:// or rediss://")
    if not redis.password or _is_weak_secret(redis.password):
        raise RuntimeError(
            "REDIS_URL must include a strong password (at least 32 chars, high entropy)"
        )

    proxy_cidrs = [
        x.strip()
        for x in str(getattr(settings, "trusted_proxy_cidrs", "")).split(",")
        if x.strip()
    ]
    if not proxy_cidrs:
        raise RuntimeError(
            "TRUSTED_PROXY_CIDRS must explicitly identify trusted edge proxies "
            "(do not leave empty or use 0.0.0.0/0)"
        )
    try:
        for cidr in proxy_cidrs:
            net = ipaddress.ip_network(cidr, strict=False)
            if net.prefixlen == 0:
                raise RuntimeError(
                    "TRUSTED_PROXY_CIDRS must not contain 0.0.0.0/0 or ::/0"
                )
    except ValueError as exc:
        raise RuntimeError("TRUSTED_PROXY_CIDRS contains an invalid CIDR") from exc

    if bool(getattr(settings, "enable_public_signup", False)):
        raise RuntimeError(
            "ENABLE_PUBLIC_SIGNUP must be false until email verification and MFA "
            "are implemented"
        )

    if bool(getattr(settings, "debug_capture", False)):
        raise RuntimeError("DEBUG_CAPTURE must be disabled in production")

    if str(getattr(settings, "log_level", "INFO")).upper() == "DEBUG":
        raise RuntimeError("LOG_LEVEL=DEBUG is not permitted in production")

    origin = str(getattr(settings, "origin_url", "") or "").strip()
    if not origin:
        raise RuntimeError("ORIGIN_URL must be set in production")
    try:
        ou = urlsplit(origin)
        if ou.scheme not in {"http", "https"}:
            raise RuntimeError("ORIGIN_URL must be http:// or https://")
        if not ou.hostname:
            raise RuntimeError("ORIGIN_URL must include a hostname")
        if ou.hostname in {"0.0.0.0", "*"}:
            raise RuntimeError("ORIGIN_URL hostname is invalid")
    except RuntimeError:
        raise
    except Exception as exc:
        raise RuntimeError(f"ORIGIN_URL is invalid: {exc}") from exc

    mode = str(getattr(settings, "mode", "enforce")).strip().lower()
    if mode not in {"shadow", "simulate", "enforce"}:
        raise RuntimeError("MODE must be shadow, simulate, or enforce")

    v5_mode = str(getattr(settings, "v5_policy_mode", "observe")).strip().lower()
    if v5_mode not in {"observe", "enforce"}:
        raise RuntimeError("V5_POLICY_MODE must be observe or enforce")
    if v5_mode == "enforce" and mode != "enforce":
        raise RuntimeError(
            "V5_POLICY_MODE=enforce requires MODE=enforce "
            "(do not enable v5 live blocking while legacy is still in shadow)"
        )

    db = str(getattr(settings, "database_url", "") or "").strip()
    if db:
        u = urlsplit(db)
        if u.scheme not in {"postgresql", "postgres"}:
            raise RuntimeError("DATABASE_URL must use postgresql:// scheme")

    # Email delivery: production must use SMTP when verification is required
    require_verify = bool(getattr(settings, "require_email_verification", True))
    mail_backend = str(getattr(settings, "mail_backend", "console") or "console").strip().lower()
    if require_verify:
        if mail_backend != "smtp":
            raise RuntimeError(
                "MAIL_BACKEND must be smtp in production when REQUIRE_EMAIL_VERIFICATION is true"
            )
        if not str(getattr(settings, "smtp_host", "") or "").strip():
            raise RuntimeError("SMTP_HOST is required when MAIL_BACKEND=smtp")
        if not str(getattr(settings, "mail_from", "") or "").strip():
            raise RuntimeError("MAIL_FROM is required when MAIL_BACKEND=smtp")

