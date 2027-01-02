"""Normalize observed paths to low-cardinality route templates."""
from __future__ import annotations

import re
import uuid
from urllib.parse import unquote

_INTEGER = re.compile(r"^[0-9]+$")
_HEX_ID = re.compile(r"^(?:0x)?[0-9a-f]{16,}$", re.I)
_PHONE = re.compile(r"^\+?[0-9][0-9(). -]{6,}[0-9]$")
_EMAIL = re.compile(r"^[^/@\s]+@[^/@\s]+\.[^/@\s]+$")
_TOKEN = re.compile(r"^[A-Za-z0-9_-]{32,}$")
_DYNAMIC_PARENTS = {
    "account", "accounts", "customer", "customers", "order", "orders",
    "user", "users", "session", "sessions", "tenant", "tenants",
}


def _is_identifier(segment: str) -> bool:
    if not segment:
        return False
    if _INTEGER.fullmatch(segment) or _HEX_ID.fullmatch(segment) or _TOKEN.fullmatch(segment):
        return True
    if _PHONE.fullmatch(segment) or _EMAIL.fullmatch(segment):
        return True
    try:
        uuid.UUID(segment)
        return True
    except ValueError:
        return False


def normalize_path(path: str, *, max_length: int = 2048) -> str:
    """Replace common identifiers with ``{id}`` without retaining query strings."""
    if not isinstance(path, str):
        return "/"
    path = path.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/") or len(path) > max_length:
        return "/"
    try:
        decoded = unquote(path, errors="replace")
    except (UnicodeError, ValueError):
        decoded = path
    segments = decoded.split("/")
    normalized = []
    for index, segment in enumerate(segments):
        if not segment:
            normalized.append("")
        elif len(segment) > 128 or _is_identifier(segment):
            normalized.append("{id}")
        elif index and segments[index - 1].lower() in _DYNAMIC_PARENTS:
            normalized.append("{id}")
        else:
            normalized.append(segment)
    result = "/".join(normalized)
    return result if result.startswith("/") else "/"
