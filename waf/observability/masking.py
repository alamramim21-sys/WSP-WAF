"""Log / audit field masking for privacy (PII, secrets)."""
from __future__ import annotations

import re
from typing import Any

_EMAIL = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
_CARD = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_BEARER = re.compile(r"(?i)(bearer\s+)[a-z0-9._\-]+")
_PASSWORD = re.compile(r'(?i)(password|passwd|pwd|secret|token|api[_-]?key)\s*[=:]\s*["\']?[^\s&"\']+')


def mask_text(s: str) -> str:
    if not s:
        return s
    s = _EMAIL.sub("[email]", s)
    s = _CARD.sub("[card]", s)
    s = _BEARER.sub(r"\1[redacted]", s)
    s = _PASSWORD.sub(r"\1=[redacted]", s)
    return s


def mask_dict(d: dict[str, Any], keys: tuple[str, ...] = ("body", "query", "cookie", "authorization")) -> dict[str, Any]:
    out = {}
    for k, v in d.items():
        if k.lower() in keys and isinstance(v, str):
            out[k] = mask_text(v)[:500]
        elif isinstance(v, dict):
            out[k] = mask_dict(v, keys)
        else:
            out[k] = v
    return out
