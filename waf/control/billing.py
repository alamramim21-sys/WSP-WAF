"""Subscription / plan limits + Stripe webhook scaffold."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class Plan:
    id: str
    name: str
    monthly_requests: int
    monthly_bandwidth_gb: int
    domains: int
    price_usd: int


PLANS = {
    "free": Plan("free", "Free", 100_000, 10, 1, 0),
    "pro": Plan("pro", "Pro", 5_000_000, 500, 10, 29),
    "business": Plan("business", "Business", 50_000_000, 5000, 100, 199),
}


def plan_limits(plan_id: str) -> Plan:
    return PLANS.get(plan_id, PLANS["free"])


def usage_over_limit(plan_id: str, usage: dict[str, Any]) -> list[str]:
    p = plan_limits(plan_id)
    warns = []
    if int(usage.get("requests") or 0) > p.monthly_requests:
        warns.append("requests")
    bw = int(usage.get("bytes_in") or 0) + int(usage.get("bytes_out") or 0)
    if bw > p.monthly_bandwidth_gb * (1024 ** 3):
        warns.append("bandwidth")
    return warns


# Stripe: set STRIPE_WEBHOOK_SECRET + handle checkout.session.completed in control API
