"""Control-plane auth — password hashing + Redis session tokens."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import Any

# OWASP-aligned PBKDF2 iteration count (600k); prefer argon2 if installed
_PBKDF2_ITERS = 600_000


def hash_password(password: str, salt: str | None = None) -> str:
    try:
        from argon2 import PasswordHasher
        return PasswordHasher().hash(password)  # includes $argon2id$ prefix
    except Exception:
        pass
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), _PBKDF2_ITERS)
    return f"pbkdf2_sha256${_PBKDF2_ITERS}${salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        # argon2 hashes look like $argon2id$v=19$m=... or $argon2i$...
        if stored.startswith("$argon2"):
            from argon2 import PasswordHasher
            return PasswordHasher().verify(stored, password)
        # legacy prefix without leading $
        if stored.startswith("argon2$"):
            from argon2 import PasswordHasher
            return PasswordHasher().verify("$" + stored, password)
        parts = stored.split("$")
        if len(parts) == 4 and parts[0] == "pbkdf2_sha256":
            _, iters_s, salt, dig = parts
            iters = int(iters_s)
            check = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), iters).hex()
            return hmac.compare_digest(check, dig)
        # legacy 3-part form
        if len(parts) == 3 and parts[0] == "pbkdf2_sha256":
            _, salt, dig = parts
            check = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120_000).hex()
            return hmac.compare_digest(check, dig)
        return False
    except Exception:
        return False


async def issue_token(redis, email: str, org_id: str, ttl: int = 86400) -> str:
    token = secrets.token_urlsafe(32)
    key = f"wsp:cp:sess:{token}"
    await redis.hset(key, mapping={"email": email, "org_id": org_id, "iat": str(int(time.time()))})
    await redis.expire(key, ttl)
    return token


async def resolve_token(redis, token: str) -> dict[str, Any] | None:
    if not token:
        return None
    data = await redis.hgetall(f"wsp:cp:sess:{token}")
    return data or None


async def revoke_token(redis, token: str) -> None:
    await redis.delete(f"wsp:cp:sess:{token}")


async def rate_limit(redis, key: str, limit: int, window: int = 300) -> bool:
    """Return True if allowed, False if rate limited."""
    try:
        k = f"wsp:cp:rl:{key}"
        n = await redis.incr(k)
        if n == 1:
            await redis.expire(k, window)
        return int(n) <= limit
    except Exception:
        return False  # fail closed for auth rate limit


# --- TOTP MFA (RFC 6238) — stdlib only, no extra dependency ---

def generate_mfa_secret() -> str:
    """Return a base32-encoded 160-bit secret suitable for authenticator apps."""
    import base64
    raw = secrets.token_bytes(20)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def generate_recovery_codes(n: int = 8) -> list[str]:
    return [secrets.token_hex(4) for _ in range(n)]


def _totp_at(secret_b32: str, for_time: int, step: int = 30, digits: int = 6) -> str:
    import base64
    import struct
    # pad base32
    pad = "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(secret_b32.upper() + pad, casefold=True)
    counter = int(for_time // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    code = code_int % (10 ** digits)
    return f"{code:0{digits}d}"


def verify_totp(secret_b32: str, code: str, *, window: int = 1, step: int = 30) -> bool:
    """Verify a TOTP code with ±window time steps."""
    if not secret_b32 or not code:
        return False
    code = str(code).strip().replace(" ", "")
    if not code.isdigit():
        return False
    now = int(time.time())
    for w in range(-window, window + 1):
        expected = _totp_at(secret_b32, now + w * step, step=step)
        if hmac.compare_digest(expected, code):
            return True
    return False


def provisioning_uri(secret_b32: str, email: str, issuer: str = "WSP-PRIME") -> str:
    from urllib.parse import quote
    label = quote(f"{issuer}:{email}")
    return (
        f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}"
        f"&algorithm=SHA1&digits=6&period=30"
    )


def hash_recovery_code(code: str) -> str:
    return hashlib.sha256(code.strip().lower().encode()).hexdigest()


def verify_recovery_code(code: str, stored_hashes: list[str]) -> tuple[bool, list[str]]:
    """Return (ok, remaining_hashes). Consumes a matching code."""
    h = hash_recovery_code(code)
    remaining = []
    matched = False
    for s in stored_hashes or []:
        if not matched and hmac.compare_digest(s, h):
            matched = True
            continue
        remaining.append(s)
    return matched, remaining
