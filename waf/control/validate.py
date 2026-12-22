"""Control-plane input validation."""
from __future__ import annotations

import ipaddress
import re


VALID_MODES = {"shadow", "simulate", "enforce"}
VALID_RULESETS = {"core", "crs", "wordpress", "laravel", "api", "generic", "virtual"}
HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.(?!-)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.?$",
    re.I,
)


def validate_mode(mode: str) -> str:
    m = (mode or "").strip().lower()
    if m not in VALID_MODES:
        raise ValueError(f"invalid mode; allowed: {sorted(VALID_MODES)}")
    return m


def validate_paranoia(p: int) -> int:
    try:
        v = int(p)
    except Exception as exc:
        raise ValueError("paranoia must be int 1-4") from exc
    if v < 1 or v > 4:
        raise ValueError("paranoia must be 1-4")
    return v


def validate_rulesets(items: list) -> list[str]:
    out = []
    for x in items or []:
        s = str(x).strip().lower()
        if s not in VALID_RULESETS:
            raise ValueError(f"invalid ruleset: {s}")
        out.append(s)
    return out or ["core"]


def validate_host(host: str, *, allow_wildcard: bool = False) -> str:
    h = (host or "").lower().strip().rstrip(".")
    if allow_wildcard and h.startswith("*."):
        base = h[2:]
        if not HOST_RE.match(base) or base.startswith("*"):
            raise ValueError("invalid wildcard host")
        return h
    if h.startswith("*"):
        raise ValueError("wildcard not allowed without verification flow")
    if not HOST_RE.match(h):
        raise ValueError("invalid host")
    return h


def validate_ip_list(items: list) -> list[str]:
    out = []
    for x in items or []:
        s = str(x).strip()
        try:
            ipaddress.ip_address(s)
        except ValueError as exc:
            raise ValueError(f"invalid IP: {s}") from exc
        out.append(s)
    return out
