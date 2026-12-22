"""Request normalization — defeat obfuscation before rule evaluation.

Handles: multi-round URL decode, unicode escapes, HTML entities,
null bytes, comment stripping, base64-looking segments, double-encoding.
"""
from __future__ import annotations

import base64
import html
import re
import codecs
import unicodedata
from urllib.parse import unquote, unquote_plus


_NULL = re.compile(r"[\x00]|%00|\\0|\\x00|\\u0000", re.I)
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_JS_LINE_COMMENT = re.compile(r"(?://|#).*$", re.M)
_C_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_UNICODE_ESC = re.compile(r"\\u([0-9a-fA-F]{4})")
_HEX_ESC = re.compile(r"\\x([0-9a-fA-F]{2})")
_BASE64ish = re.compile(r"(?:[A-Za-z0-9+/]{16,}={0,2})")


def _url_decode_rounds(s: str, rounds: int = 4) -> str:
    out = s
    for _ in range(rounds):
        try:
            n = unquote_plus(unquote(out))
        except Exception:
            break
        if n == out:
            break
        out = n
    return out


_SIMPLE_ESC = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "a": "\a",
               "\\": "\\", "'": "'", '"': '"'}
_SIMPLE_ESC_RE = re.compile(r"\\(?:([nrtbfva\\'\"])|([0-7]{1,3}))")


def _unicode_unescape(s: str) -> str:
    """Decode \\uXXXX, \\xHH, octal and common C escapes.

    Deliberately does NOT use codecs' unicode_escape: it turns every non-ASCII character into
    mojibake (UTF-8 bytes read as latin-1) and silently drops malformed escapes, both of which
    hide payloads (e.g. a BOM or CJK line-break inside `javascript:` / `Set-Cookie`).
    """
    def repl_u(m):
        try:
            return chr(int(m.group(1), 16))
        except Exception:
            return m.group(0)

    def repl_simple(m):
        if m.group(1) is not None:
            return _SIMPLE_ESC[m.group(1)]
        try:
            return chr(int(m.group(2), 8))
        except Exception:
            return m.group(0)

    s = _UNICODE_ESC.sub(repl_u, s)
    s = _HEX_ESC.sub(repl_u, s)
    return _SIMPLE_ESC_RE.sub(repl_simple, s)


def _strip_nulls(s: str) -> str:
    return _NULL.sub("", s)


_MYSQL_VERSIONED = re.compile(r"/\*!\d*")
# Server-side-include directives live inside HTML comments; keep them visible to rules.
_SSI_DIRECTIVE = re.compile(r"<!--\s*#\s*(?:exec|include|echo|config|fsize|flastmod|printenv|set)\b.*?-->", re.I | re.S)


def _strip_comments(s: str) -> str:
    """Strip comments, keeping BOTH variants so `UN/**/ION` and `UNION/**/SELECT` match.

    - space variant:  `UNION/**/SELECT` -> `UNION SELECT`
    - empty variant:  `UN/**/ION`       -> `UNION`  (MySQL treats /**/ as nothing inside tokens)
    MySQL versioned comments (`/*!50000UNION*/`) are unwrapped.
    """
    ssi = _SSI_DIRECTIVE.findall(s)
    s = _HTML_COMMENT.sub(" ", s)
    if ssi:
        s = s + "\n" + "\n".join(ssi)
    if _MYSQL_VERSIONED.search(s):
        s = _MYSQL_VERSIONED.sub(" ", s).replace("*/", " ")
    spaced = _C_BLOCK_COMMENT.sub(" ", s)
    joined = _C_BLOCK_COMMENT.sub("", s)
    if joined != spaced:
        return spaced + "\n" + joined
    return spaced


def _html_unescape(s: str) -> str:
    return html.unescape(s)


_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")


def _b64_text(token: str) -> str | None:
    """Decode a base64 token; return text only if it is plausibly human/attack text."""
    t = token.rstrip("=")
    if len(t) % 4 == 1:
        return None
    t = t.replace("-", "+").replace("_", "/")
    t += "=" * (-len(t) % 4)
    try:
        raw = base64.b64decode(t, validate=True)
        text = raw.decode("utf-8")
    except Exception:
        return None
    if len(text) < 4 or not any(c.isalnum() for c in text):
        return None
    good = sum(1 for c in text if c in "\t\r\n" or (c.isprintable() and c != "\ufffd"))
    if good / len(text) < 0.92:
        return None
    return text


def _b64_candidates(value: str, depth: int = 2) -> list[str]:
    """Decoded forms of base64-looking tokens (also handles nested base64)."""
    found: list[str] = []
    seen: set[str] = set()
    sources = [value]
    try:
        u = unquote(value)
        if u != value:
            sources.append(u)
    except Exception:
        pass
    for src in sources:
        for m in _B64_TOKEN.finditer(src):
            tok = m.group(0)
            # A token taken from a URL path keeps its leading '/', which shifts base64 alignment.
            for cand in dict.fromkeys((tok, tok.strip("/"))):
                if len(cand) < 8:
                    continue
                text = _b64_text(cand)
                if text and text not in seen:
                    seen.add(text)
                    found.append(text)
                    if depth > 1:
                        found.extend(_b64_candidates(text, depth - 1))
                    break
    return found


# Zero-width / BOM / soft-hyphen / bidi controls are never meaningful in attack-relevant text
# but are used to split keywords (`javascript:\ufeffalert(1)`).
_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")

_JUNK_TAG = re.compile(r"<[a-z]{1,2}>", re.I)


def _junk_tag_variant(s: str) -> str:
    """`o<x>nfocus=alert<x>(1)` -> `onfocus=alert(1)` (filter-evasion padding tags)."""
    t = _JUNK_TAG.sub("", s)
    return s + "\n" + t if t != s else s


_WS_INSIDE = re.compile(r"[\t\r\n\x0b\x0c]+")


def _nfkc(s: str) -> str:
    """Fold fullwidth / compatibility chars (＜script＞ -> <script>)."""
    try:
        return unicodedata.normalize("NFKC", s)
    except Exception:
        return s


def _ws_stripped_variant(s: str) -> str:
    """Append a variant with tabs/newlines removed so `jav\tascript:` still matches."""
    t = _WS_INSIDE.sub("", s)
    return s + "\n" + t if t != s else s


def normalize(value: str, *, deep: bool = True) -> str:
    """Return a normalized form suitable for signature matching."""
    if not value:
        return ""
    extras = _b64_candidates(value) if deep else []
    s = value
    s = _strip_nulls(s)
    s = _url_decode_rounds(s)
    s = _nfkc(s)   # before unicode_escape decode, which mangles non-ASCII chars
    s = _html_unescape(s)
    s = _unicode_unescape(s)
    s = _nfkc(s)
    s = _url_decode_rounds(s, rounds=2)   # fullwidth %  (％27) decodes only after NFKC
    s = _strip_nulls(s)
    s = _INVISIBLE.sub("", s)
    if deep:
        s = _strip_comments(s)
        if extras:
            s = s + "\n" + "\n".join(normalize(x, deep=False) for x in extras)
        s = _junk_tag_variant(s)
        # second pass after expansion
        s = _url_decode_rounds(s, rounds=2)
        s = _html_unescape(s)
        s = _ws_stripped_variant(s)
    return s


def normalize_path(path: str) -> str:
    """Normalize path; collapse traversal sequences and expose overlong forms for structural checks."""
    s = normalize(path, deep=False)
    # Collapse /./ and resolve obvious ../ for detection sample only
    parts: list[str] = []
    for seg in s.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    collapsed = "/" + "/".join(parts)
    return s + "\n" + collapsed
