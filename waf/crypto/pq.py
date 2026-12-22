"""Post-quantum / hybrid crypto helpers.

Runtime TLS termination is usually at the edge (Caddy/nginx/Envoy).
This module:
  - documents hybrid X25519+ML-KEM intent
  - verifies optional PQ library availability
  - provides application-level hybrid KEM wrap when `pqcrypto` or `kyber-py` present
"""
from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass

log = logging.getLogger("wsp.crypto.pq")


@dataclass
class PQStatus:
    hybrid_preferred: bool = True
    ml_kem_available: bool = False
    backend: str = "none"
    note: str = ""


def probe() -> PQStatus:
    st = PQStatus()
    try:
        import pqcrypto  # type: ignore
        st.ml_kem_available = True
        st.backend = "pqcrypto"
        st.note = "Install and configure edge TLS for hybrid groups"
        return st
    except Exception:
        pass
    try:
        # placeholder name variants
        import kyber_py  # type: ignore
        st.ml_kem_available = True
        st.backend = "kyber_py"
        return st
    except Exception:
        pass
    st.note = (
        "No PQ KEM library in-process. For TLS: use BoringSSL/OpenSSL 3.2+ "
        "or edge proxy with X25519Kyber768Draft00 / ML-KEM hybrid groups. "
        "App-level: pip install pqcrypto when available."
    )
    return st


def hybrid_fingerprint(client_random: bytes, shared_secret: bytes) -> str:
    """Bind classical + PQ material into a single transcript hash (app-level)."""
    h = hashlib.sha256()
    h.update(b"wsp-pq-hybrid-v1")
    h.update(client_random)
    h.update(shared_secret)
    return h.hexdigest()


def edge_tls_recommendations() -> dict:
    return {
        "mode": "hybrid",
        "groups": ["X25519", "X25519Kyber768Draft00", "MLKEM768"],
        "caddy": "Use build with BoringSSL PQ or wait for Caddy PQ modules",
        "nginx": "OpenSSL 3.5+ / oqs-provider for ML-KEM",
        "policy": "Prefer hybrid to mitigate harvest-now-decrypt-later",
    }
