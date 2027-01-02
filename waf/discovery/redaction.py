"""Allowlist-only sanitization for endpoint discovery metadata."""
from __future__ import annotations

import re

_MEDIA_TYPE = re.compile(r"^[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+$", re.I)
_SENSITIVE_NAME = re.compile(
    r"(?:authorization|cookie|password|passwd|secret|token|api[-_]?key|"
    r"email|phone|address|ssn|social[-_]?security)",
    re.I,
)
_EMAIL_VALUE = re.compile(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b")


def safe_content_type(value: str | None) -> str:
    if not value:
        return "unknown"
    media_type = str(value).split(";", 1)[0].strip().lower()[:128]
    return media_type if _MEDIA_TYPE.fullmatch(media_type) else "other"


def redact_metadata(metadata: dict) -> dict[str, str]:
    """Return only approved, bounded endpoint fields; discard arbitrary values."""
    method = str(metadata.get("method") or "").upper()
    if not re.fullmatch(r"[A-Z]{1,16}", method):
        method = "OTHER"
    path_template = str(metadata.get("path_template") or "/")
    if not path_template.startswith("/") or len(path_template) > 2048:
        path_template = "/"
    content_type = safe_content_type(metadata.get("content_type"))
    safe = {
        "host": str(metadata.get("host") or "").lower()[:253],
        "method": method,
        "path_template": path_template,
        "content_type": content_type,
    }
    if "tenant_id" in metadata:
        safe["tenant_id"] = str(metadata.get("tenant_id") or "")
    return safe


def redact_fields(values: dict) -> dict[str, str]:
    """Sanitize arbitrary metadata maps before they could be persisted."""
    safe = {}
    for name, value in values.items():
        key = str(name)[:128]
        if _SENSITIVE_NAME.search(key):
            continue
        text = _EMAIL_VALUE.sub("[redacted]", str(value))[:256]
        safe[key] = text
    return safe
