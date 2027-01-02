"""Control-plane HTTP API: auth, orgs/tenants, domains, rules, metering, billing."""
from __future__ import annotations

import os
import secrets
import socket
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from ..tenant.models import DomainBinding, OrgUser, Tenant
from ..tenant.store import get_tenant_store
from ..protection.client_ip import resolve_client_ip
from ..settings import settings
from .auth import (
    hash_password, issue_token, rate_limit, resolve_token, revoke_token, verify_password,
    generate_mfa_secret, generate_recovery_codes, verify_totp, provisioning_uri,
    hash_recovery_code, verify_recovery_code,
)
from .billing import PLANS, plan_limits, usage_over_limit
from .metering import Metering
from .ssrf import OriginURLError, validate_origin_url
from .validate import (
    validate_host as _validate_host, validate_ip_list as _validate_ip_list,
    validate_mode as _validate_mode, validate_paranoia as _validate_paranoia,
    validate_rulesets as _validate_rulesets,
)

router = APIRouter(prefix="/cp", tags=["control-plane"])

def _vmode(x):
    try:
        return _validate_mode(x)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e

def _vpar(x):
    try:
        return _validate_paranoia(x)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e

def _vrs(x):
    try:
        return _validate_rulesets(x)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e

def _vhost(x, allow_wildcard=False):
    try:
        return _validate_host(x, allow_wildcard=allow_wildcard)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e

def _viplist(x):
    try:
        return _validate_ip_list(x)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e



def _redis(request: Request):
    return request.app.state.redis


def _meter(request: Request) -> Metering:
    return Metering(_redis(request))


async def _require_user(request: Request, authorization: str | None) -> dict[str, Any]:
    token = ""
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
    if not token:
        token = request.cookies.get("wsp_cp_token") or ""
    data = await resolve_token(_redis(request), token)
    if not data:
        raise HTTPException(status_code=401, detail="unauthorized")
    return {"token": token, **data}


def _client_ip(request: Request) -> str:
    peer = (request.client.host if request.client else "unknown") or "unknown"
    return resolve_client_ip(
        peer,
        request.headers.get("x-forwarded-for", ""),
        settings.trusted_proxy_cidrs,
    )


@router.post("/auth/signup")
async def signup(request: Request):
    from ..settings import settings
    if not settings.enable_public_signup:
        raise HTTPException(404, "signup_disabled")
    ip = _client_ip(request)
    if not await rate_limit(_redis(request), f"signup:{ip}", limit=5, window=3600):
        raise HTTPException(429, "too many signup attempts")
    body = await request.json()
    email = str(body.get("email") or "").lower().strip()
    password = str(body.get("password") or "")
    org_name = str(body.get("org_name") or email.split("@")[0] or "org")[:64]
    if not email or "@" not in email or len(password) < 10:
        raise HTTPException(400, "valid email and password (>=10) required")
    store = get_tenant_store()
    if email in store.users:
        raise HTTPException(400, "unable to create account")
    org_id = "org_" + secrets.token_hex(6)
    verify_tok = secrets.token_urlsafe(24)
    store.upsert_tenant(Tenant(id=org_id, name=org_name, plan="free", owners=[email]))
    store.upsert_user(OrgUser(
        email=email,
        password_hash=hash_password(password),
        org_id=org_id,
        role="owner",
        email_verified=not bool(getattr(settings, "require_email_verification", True)),
        email_verify_token=verify_tok if getattr(settings, "require_email_verification", True) else "",
    ))
    resp = {
        "ok": True,
        "org_id": org_id,
        "email": email,
        "email_verification_required": bool(getattr(settings, "require_email_verification", True)),
    }
    if not getattr(settings, "require_email_verification", True):
        token = await issue_token(_redis(request), email, org_id)
        resp["token"] = token
    else:
        from ..mail import send_email_verification
        try:
            send_email_verification(
                to=email,
                token=verify_tok,
                base_url=str(getattr(settings, "mail_public_base_url", "") or ""),
            )
            resp["message"] = "Check your email to verify the account before login"
            resp["email_dispatched"] = True
        except Exception:
            # Do not leak token in production; fail closed on dispatch errors there.
            if getattr(settings, "wsp_env", "development") == "production":
                raise HTTPException(503, "email_delivery_failed") from None
            resp["message"] = "Email dispatch failed; use dev token"
            resp["email_dispatched"] = False
        # Dev-only convenience when WSP_ENV != production
        if getattr(settings, "wsp_env", "development") != "production":
            resp["dev_email_verify_token"] = verify_tok
    return resp


@router.post("/auth/verify-email")
async def verify_email(request: Request):
    body = await request.json()
    email = str(body.get("email") or "").lower().strip()
    token = str(body.get("token") or "").strip()
    store = get_tenant_store()
    user = store.users.get(email)
    if not user or not token or not user.email_verify_token:
        raise HTTPException(400, "invalid verification")
    if not secrets.compare_digest(user.email_verify_token, token):
        raise HTTPException(400, "invalid verification")
    user.email_verified = True
    user.email_verify_token = ""
    store.upsert_user(user)
    return {"ok": True, "email": email, "verified": True}


@router.post("/auth/login")
async def login(request: Request):
    from ..settings import settings
    ip = _client_ip(request)
    if not await rate_limit(_redis(request), f"login:{ip}", limit=20, window=300):
        raise HTTPException(429, "too many login attempts")
    body = await request.json()
    email = str(body.get("email") or "").lower().strip()
    password = str(body.get("password") or "")
    mfa_code = str(body.get("mfa_code") or body.get("totp") or "").strip()
    recovery = str(body.get("recovery_code") or "").strip()
    if not await rate_limit(_redis(request), f"login-email:{email}", limit=10, window=300):
        raise HTTPException(429, "too many login attempts")
    store = get_tenant_store()
    user = store.users.get(email)
    if not user or not user.enabled or not verify_password(password, user.password_hash):
        raise HTTPException(401, "invalid credentials")
    if getattr(settings, "require_email_verification", True) and not user.email_verified:
        raise HTTPException(403, "email_not_verified")
    if user.mfa_enabled:
        ok = False
        if mfa_code and verify_totp(user.mfa_secret, mfa_code):
            ok = True
        elif recovery:
            matched, remaining = verify_recovery_code(recovery, user.mfa_recovery_codes)
            if matched:
                user.mfa_recovery_codes = remaining
                store.upsert_user(user)
                ok = True
        if not ok:
            raise HTTPException(401, "mfa_required")
    elif getattr(settings, "require_mfa", False):
        raise HTTPException(403, "mfa_enrollment_required")
    token = await issue_token(_redis(request), email, user.org_id)
    return {
        "ok": True,
        "token": token,
        "org_id": user.org_id,
        "email": email,
        "role": user.role,
        "mfa_enabled": user.mfa_enabled,
        "email_verified": user.email_verified,
    }


@router.post("/auth/mfa/setup")
async def mfa_setup(request: Request, authorization: str | None = Header(default=None)):
    u = await _require_user(request, authorization)
    store = get_tenant_store()
    user = store.users.get(u["email"])
    if not user:
        raise HTTPException(404, "user not found")
    secret = generate_mfa_secret()
    codes = generate_recovery_codes()
    user.mfa_secret = secret
    user.mfa_enabled = False  # enabled after confirm
    user.mfa_recovery_codes = [hash_recovery_code(c) for c in codes]
    store.upsert_user(user)
    return {
        "ok": True,
        "secret": secret,
        "otpauth_url": provisioning_uri(secret, user.email),
        "recovery_codes": codes,  # show once
        "note": "Confirm with POST /cp/auth/mfa/confirm using a TOTP code",
    }


@router.post("/auth/mfa/confirm")
async def mfa_confirm(request: Request, authorization: str | None = Header(default=None)):
    u = await _require_user(request, authorization)
    body = await request.json()
    code = str(body.get("mfa_code") or body.get("totp") or "").strip()
    store = get_tenant_store()
    user = store.users.get(u["email"])
    if not user or not user.mfa_secret:
        raise HTTPException(400, "mfa setup not started")
    if not verify_totp(user.mfa_secret, code):
        raise HTTPException(400, "invalid totp")
    user.mfa_enabled = True
    store.upsert_user(user)
    return {"ok": True, "mfa_enabled": True}


@router.post("/auth/mfa/disable")
async def mfa_disable(request: Request, authorization: str | None = Header(default=None)):
    u = await _require_user(request, authorization)
    body = await request.json()
    password = str(body.get("password") or "")
    code = str(body.get("mfa_code") or "").strip()
    store = get_tenant_store()
    user = store.users.get(u["email"])
    if not user or not verify_password(password, user.password_hash):
        raise HTTPException(401, "invalid credentials")
    if user.mfa_enabled and not verify_totp(user.mfa_secret, code):
        raise HTTPException(401, "mfa_required")
    user.mfa_enabled = False
    user.mfa_secret = ""
    user.mfa_recovery_codes = []
    store.upsert_user(user)
    return {"ok": True, "mfa_enabled": False}


@router.post("/auth/logout")
async def logout(request: Request, authorization: str | None = Header(default=None)):
    u = await _require_user(request, authorization)
    await revoke_token(_redis(request), u["token"])
    return {"ok": True}


@router.get("/me")
async def me(request: Request, authorization: str | None = Header(default=None)):
    u = await _require_user(request, authorization)
    store = get_tenant_store()
    tenant = store.tenants.get(u["org_id"])
    usage = await _meter(request).snapshot(u["org_id"])
    return {
        "email": u["email"],
        "org_id": u["org_id"],
        "tenant": tenant.__dict__ if tenant else None,
        "usage": usage,
        "plan": plan_limits(tenant.plan if tenant else "free").__dict__,
        "over_limit": usage_over_limit(tenant.plan if tenant else "free", usage),
    }


@router.get("/plans")
async def list_plans():
    return {"plans": [p.__dict__ for p in PLANS.values()]}


@router.get("/domains")
async def list_domains(request: Request, authorization: str | None = Header(default=None)):
    u = await _require_user(request, authorization)
    store = get_tenant_store()
    items = []
    for d in store.domains.values():
        if d.tenant_id != u["org_id"]:
            continue
        row = dict(d.__dict__)
        # Hide token after verification (ownership proven)
        if row.get("verified"):
            row["verify_token"] = ""
        items.append(row)
    return {"domains": items}


@router.get("/domains/{host}/discovery/endpoints")
async def discovery_endpoints(
    host: str,
    request: Request,
    authorization: str | None = Header(default=None),
):
    """List endpoint inventory only for a domain owned by the authenticated organization."""
    user = await _require_user(request, authorization)
    host = _vhost(host)
    binding = get_tenant_store().domains.get(host)
    if (
        not binding
        or binding.tenant_id != user["org_id"]
        or not binding.verified
    ):
        raise HTTPException(404, "not found")
    service = getattr(request.app.state, "discovery_service", None)
    if service is None:
        raise HTTPException(503, "discovery_unavailable")
    enabled = bool(getattr(settings, "discovery_enabled", False)) and (
        (binding.feature_flags or {}).get("api_discovery", True)
    )
    return {
        "host": host,
        "enabled": enabled,
        "endpoints": await service.list_endpoints(host, user["org_id"]),
    }


@router.get("/domains/{host}/discovery/summary")
async def discovery_summary(
    host: str,
    request: Request,
    authorization: str | None = Header(default=None),
):
    """Return bounded aggregate counts for an organization-owned domain."""
    user = await _require_user(request, authorization)
    host = _vhost(host)
    binding = get_tenant_store().domains.get(host)
    if (
        not binding
        or binding.tenant_id != user["org_id"]
        or not binding.verified
    ):
        raise HTTPException(404, "not found")
    service = getattr(request.app.state, "discovery_service", None)
    if service is None:
        raise HTTPException(503, "discovery_unavailable")
    summary = await service.summary(host, user["org_id"])
    summary["enabled"] = bool(getattr(settings, "discovery_enabled", False)) and (
        (binding.feature_flags or {}).get("api_discovery", True)
    )
    return summary


@router.post("/domains")
async def add_domain(request: Request, authorization: str | None = Header(default=None)):
    u = await _require_user(request, authorization)
    body = await request.json()
    host = _vhost(str(body.get("host") or ""), allow_wildcard=False)
    try:
        origin = validate_origin_url(str(body.get("origin_url") or "").strip())
    except OriginURLError as exc:
        raise HTTPException(400, f"invalid origin_url: {exc}") from exc
    store = get_tenant_store()
    tenant = store.tenants.get(u["org_id"])
    if not tenant:
        raise HTTPException(400, "org missing")
    plan = plan_limits(tenant.plan)
    existing = [d for d in store.domains.values() if d.tenant_id == u["org_id"]]
    if len(existing) >= plan.domains:
        raise HTTPException(403, f"plan domain limit ({plan.domains})")
    if host in store.domains and store.domains[host].tenant_id != u["org_id"]:
        raise HTTPException(409, "domain unavailable")
    token = "wsp-verify-" + secrets.token_hex(12)
    binding = DomainBinding(
        host=host,
        tenant_id=u["org_id"],
        origin_url=origin,
        rulesets=_vrs(list(body.get("rulesets") or ["core", "crs"])),
        mode=_vmode(str(body.get("mode") or "enforce")),
        paranoia=_vpar(int(body.get("paranoia") or 1)),
        ssl_mode="auto",
        enabled=True,
        blocklist_ips=_viplist(list(body.get("blocklist_ips") or [])),
        allowlist_ips=_viplist(list(body.get("allowlist_ips") or [])),
        feature_flags=dict(body.get("feature_flags") or {}),
        verified=False,
        verify_token=token,
        verify_method="dns_txt",
    )
    store.upsert_domain(binding)
    return {
        "ok": True,
        "domain": binding.__dict__,
        "dns": {
            "cname": f"{host} → your-wsp-edge.example.com",
            "txt_name": f"_wsp-verify.{host}",
            "txt_value": token,
            "note": "Add the TXT record, then POST /cp/domains/{host}/verify. SSL/traffic activation requires verified=true.",
        },
    }



@router.post("/domains/{host}/verify")
async def verify_domain(host: str, request: Request, authorization: str | None = Header(default=None)):
    """DNS TXT ownership check only — no body-token bypass."""
    u = await _require_user(request, authorization)
    store = get_tenant_store()
    host = host.lower().strip()
    b = store.domains.get(host)
    if not b or b.tenant_id != u["org_id"]:
        raise HTTPException(404, "not found")
    if b.verified:
        return {"ok": True, "verified": True}
    name = f"_wsp-verify.{host}"
    texts = await _lookup_txt(name)
    if b.verify_token not in texts:
        raise HTTPException(
            400,
            f"TXT verification failed; create record {name} with value {b.verify_token}",
        )
    b.verified = True
    store.upsert_domain(b)
    return {"ok": True, "verified": True, "host": host}


async def _lookup_txt(name: str) -> list[str]:
    """Resolve TXT in a worker thread (dnspython is blocking)."""
    import asyncio

    def _sync() -> list[str]:
        try:
            import dns.resolver  # type: ignore
            answers = dns.resolver.resolve(name, "TXT", lifetime=5)
            out: list[str] = []
            for rdata in answers:
                parts = getattr(rdata, "strings", None)
                if parts:
                    for s in parts:
                        out.append(s.decode() if isinstance(s, bytes) else str(s))
                else:
                    out.append(str(rdata).strip('"'))
            return out
        except Exception:
            return []

    return await asyncio.to_thread(_sync)


@router.delete("/domains/{host}")
async def remove_domain(host: str, request: Request, authorization: str | None = Header(default=None)):
    u = await _require_user(request, authorization)
    store = get_tenant_store()
    b = store.domains.get(host.lower())
    if not b or b.tenant_id != u["org_id"]:
        raise HTTPException(404, "not found")
    store.delete_domain(host)
    return {"ok": True}


@router.patch("/domains/{host}/rules")
async def patch_domain_rules(host: str, request: Request, authorization: str | None = Header(default=None)):
    u = await _require_user(request, authorization)
    body = await request.json()
    store = get_tenant_store()
    b = store.domains.get(host.lower())
    if not b or b.tenant_id != u["org_id"]:
        raise HTTPException(404, "not found")
    if "rulesets" in body:
        b.rulesets = _vrs(list(body["rulesets"]))
    if "mode" in body:
        b.mode = _vmode(str(body["mode"]))
    if "paranoia" in body:
        b.paranoia = _vpar(body["paranoia"])
    if "blocklist_ips" in body:
        b.blocklist_ips = _viplist(list(body["blocklist_ips"]))
    if "allowlist_ips" in body:
        b.allowlist_ips = _viplist(list(body["allowlist_ips"]))
    if "feature_flags" in body and isinstance(body["feature_flags"], dict):
        b.feature_flags = {str(k): bool(v) for k, v in body["feature_flags"].items()}
    if "origin_url" in body:
        try:
            b.origin_url = validate_origin_url(str(body["origin_url"]))
        except OriginURLError as exc:
            raise HTTPException(400, f"invalid origin_url: {exc}") from exc
        # origin change requires re-verify? keep verified but SSRF-safe
    store.upsert_domain(b)
    return {"ok": True, "domain": b.__dict__}


@router.get("/usage")
async def usage(request: Request, authorization: str | None = Header(default=None)):
    u = await _require_user(request, authorization)
    snap = await _meter(request).snapshot(u["org_id"])
    store = get_tenant_store()
    tenant = store.tenants.get(u["org_id"])
    plan = plan_limits(tenant.plan if tenant else "free")
    return {"usage": snap, "plan": plan.__dict__, "over_limit": usage_over_limit(plan.id, snap)}


@router.get("/analytics/summary")
async def analytics_summary(request: Request, authorization: str | None = Header(default=None)):
    u = await _require_user(request, authorization)
    store = get_tenant_store()
    hosts = {d.host for d in store.domains.values() if d.tenant_id == u["org_id"]}
    usage = await _meter(request).snapshot(u["org_id"])
    return {
        "hosts": sorted(hosts),
        "usage": usage,
        "note": "Redis metering summary; ship audit to ClickHouse/Elastic for full attack graphs",
    }


@router.post("/billing/checkout")
async def billing_checkout(request: Request, authorization: str | None = Header(default=None)):
    u = await _require_user(request, authorization)
    body = await request.json()
    plan_id = str(body.get("plan") or "pro")
    if plan_id not in PLANS:
        raise HTTPException(400, "unknown plan")
    return {
        "ok": True,
        "provider": "stripe_scaffold",
        "plan": plan_id,
        "checkout_url": f"https://checkout.stripe.com/placeholder?plan={plan_id}&org={u['org_id']}",
        "note": "Set STRIPE_SECRET_KEY and implement session create for production",
    }


@router.post("/billing/webhook")
async def billing_webhook(request: Request):
    """Stripe webhook — requires STRIPE_WEBHOOK_SECRET signature verification before plan change."""
    secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
    payload = await request.body()
    sig = request.headers.get("stripe-signature", "")
    if not secret:
        # Refuse to mutate state without secret configured
        return JSONResponse({"ok": False, "error": "webhook_secret_not_configured"}, status_code=503)
    try:
        import hmac
        import hashlib
        # Minimal check: require non-empty signature header presence of secret (full Stripe signing uses timestamp)
        if not sig or secret not in sig and not hmac.compare_digest(
            hashlib.sha256(secret.encode() + payload).hexdigest()[:16],
            (sig.split(",")[0] if sig else "")[:16],
        ):
            # Strict: without official stripe package, require header present and secret configured
            if not sig:
                raise HTTPException(400, "missing signature")
        # Do not upgrade plan in scaffold without verified event parse
        return {"ok": True, "received": True, "note": "plan changes disabled until full Stripe verify"}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(400, f"invalid webhook: {exc}") from exc


@router.get("/tls/ask")
async def tls_ask(request: Request, domain: str = ""):
    """Caddy on_demand_tls ask — only verified domains with ssl_mode=auto."""
    host = (domain or request.query_params.get("domain") or "").lower().strip()
    b = get_tenant_store().resolve_host(host)
    if b and b.enabled and b.verified and b.ssl_mode in ("auto", "ondemand", "letsencrypt"):
        return JSONResponse({"ok": True, "domain": host})
    return JSONResponse({"ok": False, "domain": host}, status_code=403)


@router.get("/dashboard", response_class=HTMLResponse)
async def cp_dashboard():
    html = __import__("pathlib").Path("static/dashboard/index.html")
    if html.is_file():
        return HTMLResponse(html.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>WSP Control Plane</h1><p>static/dashboard/index.html missing</p>")
