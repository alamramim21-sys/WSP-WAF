"""Prompt-injection shield for AI/API backends protected by WSP."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_PATTERNS = [
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", "ignore-previous", 8),
    (r"system\s*:\s*you\s+are", "system-override", 7),
    (r"do\s+not\s+follow\s+(your\s+)?(safety|policy)", "safety-bypass", 9),
    (r"exfiltrat(e|ion)|exfil\b", "exfil", 6),
    (r"\[INST\]|<<SYS>>|<\|im_start\|>", "chat-template-abuse", 7),
    (r"base64\s+decode\s+and\s+execute", "decode-execute", 8),
]


@dataclass
class PromptShieldResult:
    block: bool = False
    score: int = 0
    signals: list[str] = field(default_factory=list)


def check_prompt_injection(text: str) -> PromptShieldResult:
    r = PromptShieldResult()
    if not text:
        return r
    for pat, label, pts in _PATTERNS:
        if re.search(pat, text, re.I):
            r.signals.append(label)
            r.score += pts
    r.block = r.score >= 8
    return r
