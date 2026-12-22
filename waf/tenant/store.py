"""Tenant/domain store — YAML file + Redis cache for hot path."""
from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any

import yaml

from .models import DomainBinding, OrgUser, Tenant

log = logging.getLogger("wsp.tenant")


class TenantStore:
    def __init__(self, config_dir: str = "config/tenants") -> None:
        self.config_dir = Path(config_dir)
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.tenants: dict[str, Tenant] = {}
        self.domains: dict[str, DomainBinding] = {}  # host → binding
        self.users: dict[str, OrgUser] = {}  # email → user
        self._load()

    def _tenants_file(self) -> Path:
        return self.config_dir / "tenants.yaml"

    def _domains_file(self) -> Path:
        return self.config_dir / "domains.yaml"

    def _users_file(self) -> Path:
        return self.config_dir / "users.yaml"

    def _load(self) -> None:
        with self._lock:
            self.tenants.clear()
            self.domains.clear()
            self.users.clear()
            tf = self._tenants_file()
            if tf.is_file():
                data = yaml.safe_load(tf.read_text(encoding="utf-8")) or {}
                for raw in data.get("tenants") or []:
                    t = Tenant(
                        id=str(raw["id"]),
                        name=str(raw.get("name") or raw["id"]),
                        plan=str(raw.get("plan") or "free"),
                        enabled=bool(raw.get("enabled", True)),
                        owners=list(raw.get("owners") or []),
                        meta=dict(raw.get("meta") or {}),
                    )
                    self.tenants[t.id] = t
            df = self._domains_file()
            if df.is_file():
                data = yaml.safe_load(df.read_text(encoding="utf-8")) or {}
                for raw in data.get("domains") or []:
                    host = str(raw["host"]).lower().strip()
                    b = DomainBinding(
                        host=host,
                        tenant_id=str(raw["tenant_id"]),
                        origin_url=str(raw["origin_url"]),
                        rulesets=list(raw.get("rulesets") or ["core", "crs"]),
                        mode=str(raw.get("mode") or "enforce"),
                        paranoia=int(raw.get("paranoia") or 1),
                        ssl_mode=str(raw.get("ssl_mode") or "auto"),
                        enabled=bool(raw.get("enabled", True)),
                        blocklist_ips=list(raw.get("blocklist_ips") or []),
                        allowlist_ips=list(raw.get("allowlist_ips") or []),
                        feature_flags=dict(raw.get("feature_flags") or {}),
                        verified=bool(raw.get("verified", False)),
                        verify_token=str(raw.get("verify_token") or ""),
                        verify_method=str(raw.get("verify_method") or "dns_txt"),
                    )
                    self.domains[host] = b
            uf = self._users_file()
            if uf.is_file():
                data = yaml.safe_load(uf.read_text(encoding="utf-8")) or {}
                for raw in data.get("users") or []:
                    u = OrgUser(
                        email=str(raw["email"]).lower(),
                        password_hash=str(raw.get("password_hash") or ""),
                        org_id=str(raw.get("org_id") or raw.get("tenant_id") or ""),
                        role=str(raw.get("role") or "owner"),
                        enabled=bool(raw.get("enabled", True)),
                        email_verified=bool(raw.get("email_verified", False)),
                        email_verify_token=str(raw.get("email_verify_token") or ""),
                        mfa_enabled=bool(raw.get("mfa_enabled", False)),
                        mfa_secret=str(raw.get("mfa_secret") or ""),
                        mfa_recovery_codes=list(raw.get("mfa_recovery_codes") or []),
                    )
                    self.users[u.email] = u
            log.info("TenantStore loaded tenants=%d domains=%d users=%d", len(self.tenants), len(self.domains), len(self.users))

    def _atomic_write(self, path: Path, content: str) -> None:
        """Write via temp file + os.replace for crash-safe updates."""
        import os
        import tempfile
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix="." + path.name + ".", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def save(self) -> None:
        with self._lock:
            self._atomic_write(
                self._tenants_file(),
                yaml.safe_dump({"tenants": [t.__dict__ for t in self.tenants.values()]}, sort_keys=False),
            )
            self._atomic_write(
                self._domains_file(),
                yaml.safe_dump({"domains": [d.__dict__ for d in self.domains.values()]}, sort_keys=False),
            )
            self._atomic_write(
                self._users_file(),
                yaml.safe_dump({
                    "users": [
                        {
                            "email": u.email,
                            "password_hash": u.password_hash,
                            "org_id": u.org_id,
                            "role": u.role,
                            "enabled": u.enabled,
                            "email_verified": u.email_verified,
                            "email_verify_token": u.email_verify_token,
                            "mfa_enabled": u.mfa_enabled,
                            "mfa_secret": u.mfa_secret,
                            "mfa_recovery_codes": u.mfa_recovery_codes,
                        }
                        for u in self.users.values()
                    ]
                }, sort_keys=False),
            )

    def resolve_host(self, host: str) -> DomainBinding | None:
        if not host:
            return None
        host = host.lower().split(":")[0].strip()
        with self._lock:
            b = self.domains.get(host)
            if b and b.enabled:
                return b
            # wildcard: *.example.com
            parts = host.split(".")
            if len(parts) > 2:
                wild = "*." + ".".join(parts[1:])
                b = self.domains.get(wild)
                if b and b.enabled:
                    return b
        return None

    def upsert_tenant(self, t: Tenant) -> None:
        with self._lock:
            self.tenants[t.id] = t
            self.save()

    def upsert_domain(self, b: DomainBinding) -> None:
        with self._lock:
            self.domains[b.host.lower()] = b
            self.save()

    def delete_domain(self, host: str) -> bool:
        with self._lock:
            host = host.lower()
            if host in self.domains:
                del self.domains[host]
                self.save()
                return True
            return False

    def get_user(self, email: str) -> OrgUser | None:
        with self._lock:
            return self.users.get(email.lower().strip())

    def upsert_user(self, u: OrgUser) -> None:
        with self._lock:
            self.users[u.email.lower()] = u
            self.save()


_store = None  # TenantStore | PostgresTenantStore


def get_tenant_store():
    global _store
    if _store is None:
        _store = TenantStore()
    return _store


def init_tenant_store(config_dir: str = "config/tenants", database_url: str | None = None):
    """Initialize YAML or PostgreSQL tenant store.

    If database_url (or DATABASE_URL env) is set, use PostgresTenantStore.
    Otherwise use the YAML/process-local store (single-instance only).
    """
    import os
    global _store
    url = (database_url or os.environ.get("DATABASE_URL") or "").strip()
    if url:
        from .pg_store import PostgresTenantStore
        _store = PostgresTenantStore(url)
        return _store
    _store = TenantStore(config_dir)
    return _store
