"""PostgreSQL-backed tenant store for multi-instance deployments.

Requires DATABASE_URL=postgresql://user:pass@host:5432/wsp
Falls back is handled by the factory in store.py.
"""
from __future__ import annotations

import json
import logging
import threading
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .models import DomainBinding, OrgUser, Tenant

log = logging.getLogger("wsp.tenant.pg")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS wsp_tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    plan TEXT NOT NULL DEFAULT 'free',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    owners JSONB NOT NULL DEFAULT '[]',
    meta JSONB NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS wsp_domains (
    host TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES wsp_tenants(id) ON DELETE CASCADE,
    origin_url TEXT NOT NULL,
    rulesets JSONB NOT NULL DEFAULT '["core","crs"]',
    mode TEXT NOT NULL DEFAULT 'enforce',
    paranoia INT NOT NULL DEFAULT 1,
    ssl_mode TEXT NOT NULL DEFAULT 'auto',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    blocklist_ips JSONB NOT NULL DEFAULT '[]',
    allowlist_ips JSONB NOT NULL DEFAULT '[]',
    feature_flags JSONB NOT NULL DEFAULT '{}',
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    verify_token TEXT NOT NULL DEFAULT '',
    verify_method TEXT NOT NULL DEFAULT 'dns_txt'
);
CREATE TABLE IF NOT EXISTS wsp_users (
    email TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    org_id TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'owner',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    email_verify_token TEXT NOT NULL DEFAULT '',
    mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_secret TEXT NOT NULL DEFAULT '',
    mfa_recovery_codes JSONB NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_domains_tenant ON wsp_domains(tenant_id);
CREATE INDEX IF NOT EXISTS idx_users_org ON wsp_users(org_id);
"""


def _json(v: Any) -> str:
    return json.dumps(v if v is not None else None)


class PostgresTenantStore:
    """Thread-safe PostgreSQL tenant/domain/user repository."""

    def __init__(self, database_url: str) -> None:
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise RuntimeError(
                "psycopg is required for PostgreSQL tenant store. "
                "Install with: pip install 'psycopg[binary]>=3.1'"
            ) from exc
        self._psycopg = psycopg
        self._dict_row = dict_row
        self.database_url = database_url
        self._lock = threading.RLock()
        # Hot-path caches (refreshed on write)
        self.tenants: dict[str, Tenant] = {}
        self.domains: dict[str, DomainBinding] = {}
        self.users: dict[str, OrgUser] = {}
        self._ensure_schema()
        self._reload()

    def _connect(self):
        return self._psycopg.connect(self.database_url, row_factory=self._dict_row)

    def _ensure_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(SCHEMA_SQL)
            # Keep the default for newly-created domain rows aligned with enforcement.
            conn.execute("ALTER TABLE wsp_domains ALTER COLUMN mode SET DEFAULT 'enforce'")
            conn.commit()
        log.info("PostgresTenantStore schema ready")

    def _reload(self) -> None:
        with self._lock:
            self.tenants.clear()
            self.domains.clear()
            self.users.clear()
            with self._connect() as conn:
                for row in conn.execute("SELECT * FROM wsp_tenants"):
                    t = Tenant(
                        id=row["id"],
                        name=row["name"],
                        plan=row["plan"],
                        enabled=bool(row["enabled"]),
                        owners=list(row["owners"] or []),
                        meta=dict(row["meta"] or {}),
                    )
                    self.tenants[t.id] = t
                for row in conn.execute("SELECT * FROM wsp_domains"):
                    host = str(row["host"]).lower().strip()
                    b = DomainBinding(
                        host=host,
                        tenant_id=row["tenant_id"],
                        origin_url=row["origin_url"],
                        rulesets=list(row["rulesets"] or ["core", "crs"]),
                        mode=row["mode"] or "enforce",
                        paranoia=int(row["paranoia"] or 1),
                        ssl_mode=row["ssl_mode"] or "auto",
                        enabled=bool(row["enabled"]),
                        blocklist_ips=list(row["blocklist_ips"] or []),
                        allowlist_ips=list(row["allowlist_ips"] or []),
                        feature_flags=dict(row["feature_flags"] or {}),
                        verified=bool(row["verified"]),
                        verify_token=row["verify_token"] or "",
                        verify_method=row["verify_method"] or "dns_txt",
                    )
                    self.domains[host] = b
                for row in conn.execute("SELECT * FROM wsp_users"):
                    email = str(row["email"]).lower().strip()
                    u = OrgUser(
                        email=email,
                        password_hash=row["password_hash"],
                        org_id=row["org_id"],
                        role=row["role"] or "owner",
                        enabled=bool(row["enabled"]),
                        email_verified=bool(row["email_verified"]),
                        email_verify_token=row["email_verify_token"] or "",
                        mfa_enabled=bool(row["mfa_enabled"]),
                        mfa_secret=row["mfa_secret"] or "",
                        mfa_recovery_codes=list(row["mfa_recovery_codes"] or []),
                    )
                    self.users[email] = u
            log.info(
                "PostgresTenantStore loaded tenants=%d domains=%d users=%d",
                len(self.tenants), len(self.domains), len(self.users),
            )

    def save(self) -> None:
        """No-op: writes are immediate. Kept for interface compatibility."""
        return

    def resolve_host(self, host: str) -> DomainBinding | None:
        if not host:
            return None
        host = host.lower().split(":")[0].strip()
        with self._lock:
            b = self.domains.get(host)
            if b and b.enabled:
                return b
            parts = host.split(".")
            if len(parts) > 2:
                wild = "*." + ".".join(parts[1:])
                b = self.domains.get(wild)
                if b and b.enabled:
                    return b
        return None

    def get_user(self, email: str) -> OrgUser | None:
        with self._lock:
            return self.users.get(email.lower().strip())

    def upsert_tenant(self, t: Tenant) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO wsp_tenants (id, name, plan, enabled, owners, meta)
                    VALUES (%s, %s, %s, %s, %s::jsonb, %s::jsonb)
                    ON CONFLICT (id) DO UPDATE SET
                      name=EXCLUDED.name, plan=EXCLUDED.plan, enabled=EXCLUDED.enabled,
                      owners=EXCLUDED.owners, meta=EXCLUDED.meta
                    """,
                    (t.id, t.name, t.plan, t.enabled, _json(t.owners), _json(t.meta)),
                )
                conn.commit()
            self.tenants[t.id] = t

    def upsert_domain(self, b: DomainBinding) -> None:
        host = b.host.lower()
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO wsp_domains (
                      host, tenant_id, origin_url, rulesets, mode, paranoia, ssl_mode,
                      enabled, blocklist_ips, allowlist_ips, feature_flags,
                      verified, verify_token, verify_method
                    ) VALUES (
                      %s,%s,%s,%s::jsonb,%s,%s,%s,%s,%s::jsonb,%s::jsonb,%s::jsonb,%s,%s,%s
                    )
                    ON CONFLICT (host) DO UPDATE SET
                      tenant_id=EXCLUDED.tenant_id, origin_url=EXCLUDED.origin_url,
                      rulesets=EXCLUDED.rulesets, mode=EXCLUDED.mode, paranoia=EXCLUDED.paranoia,
                      ssl_mode=EXCLUDED.ssl_mode, enabled=EXCLUDED.enabled,
                      blocklist_ips=EXCLUDED.blocklist_ips, allowlist_ips=EXCLUDED.allowlist_ips,
                      feature_flags=EXCLUDED.feature_flags, verified=EXCLUDED.verified,
                      verify_token=EXCLUDED.verify_token, verify_method=EXCLUDED.verify_method
                    """,
                    (
                        host, b.tenant_id, b.origin_url, _json(b.rulesets), b.mode,
                        b.paranoia, b.ssl_mode, b.enabled, _json(b.blocklist_ips),
                        _json(b.allowlist_ips), _json(b.feature_flags),
                        b.verified, b.verify_token, b.verify_method,
                    ),
                )
                conn.commit()
            self.domains[host] = b

    def delete_domain(self, host: str) -> bool:
        host = host.lower()
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute("DELETE FROM wsp_domains WHERE host=%s", (host,))
                conn.commit()
                deleted = cur.rowcount > 0
            if host in self.domains:
                del self.domains[host]
            return deleted

    def upsert_user(self, u: OrgUser) -> None:
        email = u.email.lower()
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO wsp_users (
                      email, password_hash, org_id, role, enabled,
                      email_verified, email_verify_token, mfa_enabled, mfa_secret, mfa_recovery_codes
                    ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)
                    ON CONFLICT (email) DO UPDATE SET
                      password_hash=EXCLUDED.password_hash, org_id=EXCLUDED.org_id,
                      role=EXCLUDED.role, enabled=EXCLUDED.enabled,
                      email_verified=EXCLUDED.email_verified,
                      email_verify_token=EXCLUDED.email_verify_token,
                      mfa_enabled=EXCLUDED.mfa_enabled, mfa_secret=EXCLUDED.mfa_secret,
                      mfa_recovery_codes=EXCLUDED.mfa_recovery_codes
                    """,
                    (
                        email, u.password_hash, u.org_id, u.role, u.enabled,
                        u.email_verified, u.email_verify_token, u.mfa_enabled,
                        u.mfa_secret, _json(u.mfa_recovery_codes),
                    ),
                )
                conn.commit()
            self.users[email] = u


def migrate_yaml_to_postgres(config_dir: str, database_url: str) -> dict[str, int]:
    """One-shot migration helper: load YAML store and write into Postgres."""
    from .store import TenantStore  # YAML implementation

    yaml_store = TenantStore(config_dir)
    pg = PostgresTenantStore(database_url)
    for t in yaml_store.tenants.values():
        pg.upsert_tenant(t)
    for b in yaml_store.domains.values():
        pg.upsert_domain(b)
    for u in yaml_store.users.values():
        pg.upsert_user(u)
    return {
        "tenants": len(pg.tenants),
        "domains": len(pg.domains),
        "users": len(pg.users),
    }
