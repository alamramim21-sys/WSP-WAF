"""LLM-based attack explanation + auto-rule suggestion (provider-pluggable).

Without an API key, uses deterministic local templates (no external call).
Set WSP_LLM_API_URL + WSP_LLM_API_KEY for real GenAI.
"""
from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any

log = logging.getLogger("wsp.ai.explain")


@dataclass
class Explanation:
    summary: str
    attack_family: str
    confidence: float
    suggested_rule: dict[str, Any] = field(default_factory=dict)
    source: str = "local-template"


_FAMILY_PATTERNS = [
    (r"union\s+select|information_schema|sleep\s*\(", "sqli", "SQL injection pattern"),
    (r"<script|javascript:|onerror\s*=", "xss", "Cross-site scripting pattern"),
    (r"\.\./|etc/passwd|%2e%2e", "lfi", "Path traversal / LFI"),
    (r";\s*(cat|bash|curl|wget)|\$\(|xp_cmdshell", "rce", "Command injection / RCE"),
    (r"\b(sk-|api[_-]?key|bearer\s+)", "secret-probe", "Secret / credential probe"),
    (r"ignore\s+previous\s+instructions|system\s*:\s*", "prompt-injection", "LLM prompt injection"),
]


def explain_locally(path: str, query: str, body: str, matches: list[dict]) -> Explanation:
    blob = f"{path}\n{query}\n{body}\n" + json.dumps(matches)
    for pat, family, title in _FAMILY_PATTERNS:
        if re.search(pat, blob, re.I):
            rule = {
                "id": f"AUTO-{family.upper()}-1",
                "msg": f"Auto-suggested rule for {title}",
                "severity": "HIGH",
                "score": 4,
                "phase": "request_uri",
                "targets": ["uri", "query", "body"],
                "pattern": pat,
                "paranoia": 1,
                "tags": ["auto", family],
                "enabled": False,  # human-in-the-loop
            }
            return Explanation(
                summary=f"{title}. Matched rules: {[m.get('id') for m in matches[:5]]}. Review before enforce.",
                attack_family=family,
                confidence=0.75,
                suggested_rule=rule,
                source="local-template",
            )
    return Explanation(
        summary=f"Anomalous request with {len(matches)} rule hits; no strong family template matched.",
        attack_family="unknown",
        confidence=0.4,
        source="local-template",
    )


async def explain_with_llm(path: str, query: str, body: str, matches: list[dict]) -> Explanation:
    url = os.environ.get("WSP_LLM_API_URL", "")
    key = os.environ.get("WSP_LLM_API_KEY", "")
    local = explain_locally(path, query, body, matches)
    if not url or not key:
        return local
    try:
        import httpx
        prompt = {
            "path": path,
            "query": query[:500],
            "body": body[:1000],
            "matches": matches[:10],
            "instruction": "Classify attack family and propose one WAF regex rule JSON; do not enable automatically.",
        }
        async with httpx.AsyncClient(timeout=20.0) as client:
            r = await client.post(url, headers={"Authorization": f"Bearer {key}"}, json=prompt)
            if r.status_code >= 400:
                return local
            data = r.json()
            return Explanation(
                summary=str(data.get("summary") or local.summary),
                attack_family=str(data.get("attack_family") or local.attack_family),
                confidence=float(data.get("confidence") or local.confidence),
                suggested_rule=dict(data.get("suggested_rule") or local.suggested_rule),
                source="llm",
            )
    except Exception as exc:
        log.debug("llm explain failed: %s", exc)
        return local
