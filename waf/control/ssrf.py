"""Block SSRF via tenant origin_url — scheme/host/IP validation after DNS resolve."""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


class OriginURLError(ValueError):
    pass


# Extra networks not always covered uniformly across Python versions
_EXTRA_BLOCKED = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),   # CGNAT — Alibaba/Tailscale-style metadata paths
    ipaddress.ip_network("198.18.0.0/15"),   # benchmarking
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),    # TEST-NET
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("240.0.0.0/4"),
]


def _ip_blocked(ip: ipaddress._BaseAddress) -> bool:
    # Prefer is_global when available (False for private, loopback, link-local, CGNAT, etc.)
    try:
        if hasattr(ip, "is_global") and not ip.is_global:
            return True
    except Exception:
        pass
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
        return True
    for net in _EXTRA_BLOCKED:
        try:
            if ip in net:
                return True
        except Exception:
            continue
    return False


def resolve_and_check_host(host: str, port: int | None = None) -> None:
    """Resolve hostname and ensure no blocked addresses (call again at forward time)."""
    try:
        ip = ipaddress.ip_address(host)
        if _ip_blocked(ip):
            raise OriginURLError(f"blocked address: {ip}")
        return
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, port or 0, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise OriginURLError(f"DNS resolve failed: {e}") from e
    if not infos:
        raise OriginURLError("DNS returned no addresses")
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if _ip_blocked(ip):
            raise OriginURLError(f"resolved to blocked address: {ip}")


def validate_origin_url(url: str, *, allow_private: bool = False) -> str:
    if not url or not isinstance(url, str):
        raise OriginURLError("empty origin_url")
    url = url.strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise OriginURLError("only http/https schemes allowed")
    if not parsed.hostname:
        raise OriginURLError("missing hostname")
    if parsed.username or parsed.password:
        raise OriginURLError("userinfo not allowed in origin_url")
    host = parsed.hostname
    if not allow_private:
        resolve_and_check_host(host, parsed.port)
    port = parsed.port
    if port:
        return f"{parsed.scheme}://{host}:{port}"
    return f"{parsed.scheme}://{host}"
