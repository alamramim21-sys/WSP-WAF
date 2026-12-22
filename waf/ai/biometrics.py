"""Behavioral biometrics — extends mouse/key timing with dynamics features."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class BioResult:
    score: int = 0  # bot-likeness 0-100
    signals: list[str] = field(default_factory=list)


def analyze_biometrics(payload: dict[str, Any]) -> BioResult:
    r = BioResult()
    moves = payload.get("mouse_path") or []
    key_intervals = payload.get("key_intervals_ms") or []
    dwell = payload.get("key_dwell_ms") or []
    touch_pressure = payload.get("touch_pressure") or []

    # Perfect interval cadence → bot
    if len(key_intervals) >= 5:
        avg = sum(key_intervals) / len(key_intervals)
        var = sum((x - avg) ** 2 for x in key_intervals) / len(key_intervals)
        if var < 5:
            r.score += 25
            r.signals.append("key-interval-too-regular")

    if len(dwell) >= 5:
        if max(dwell) - min(dwell) < 3:
            r.score += 15
            r.signals.append("key-dwell-flat")

    # Mouse path: zero jitter
    if len(moves) >= 10:
        pts = [(m.get("x", 0), m.get("y", 0)) for m in moves if isinstance(m, dict)]
        if len(pts) >= 10:
            # collinearity proxy
            xs = [p[0] for p in pts]
            if max(xs) - min(xs) > 0 and all(abs(p[1] - pts[0][1]) < 2 for p in pts):
                r.score += 20
                r.signals.append("mouse-linear")

    if touch_pressure and all(p == touch_pressure[0] for p in touch_pressure):
        r.score += 10
        r.signals.append("touch-pressure-constant")

    # webdriver already handled upstream; boost if present
    if payload.get("webdriver"):
        r.score += 30
        r.signals.append("webdriver")

    r.score = min(100, r.score)
    return r
