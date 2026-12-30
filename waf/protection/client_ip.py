"""Trusted-proxy-aware client IP extraction."""
from __future__ import annotations

import ipaddress


def parse_networks(value: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse a comma-separated network list without silently ignoring bad entries."""
    networks = []
    for item in (value or "").split(","):
        item = item.strip()
        if item:
            networks.append(ipaddress.ip_network(item, strict=False))
    return networks


def resolve_client_ip(peer: str, forwarded_for: str, trusted_proxy_cidrs: str) -> str:
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return "unknown"

    try:
        trusted = parse_networks(trusted_proxy_cidrs)
    except ValueError:
        return str(peer_ip)

    if any(peer_ip in net for net in trusted):
        chain = []
        raw_items = forwarded_for.split(",")
        if forwarded_for and any(not item.strip() for item in raw_items):
            return str(peer_ip)
        forwarded_items = [item.strip() for item in raw_items if item.strip()]
        if len(forwarded_items) > 32:
            return str(peer_ip)
        for item in forwarded_items:
            try:
                chain.append(ipaddress.ip_address(item.strip()))
            except ValueError:
                return str(peer_ip)
        chain.append(peer_ip)
        for candidate in reversed(chain):
            if not any(candidate in net for net in trusted):
                return str(candidate)
    return str(peer_ip)


def is_trusted_proxy(peer: str, trusted_proxy_cidrs: str) -> bool:
    """Return true only for an explicitly configured proxy peer."""
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return False
    try:
        return any(peer_ip in net for net in parse_networks(trusted_proxy_cidrs))
    except ValueError:
        return False
