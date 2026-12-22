"""Simple expression language for rules beyond pure regex.

Supported operators (evaluated left-to-right, short-circuit where possible):
  contains, not_contains, startswith, endswith, eq, ne, regex
  gt, gte, lt, lte          (numeric / length)
  exists, not_exists
  in, not_in                (comma-separated list)
  len_gt, len_lt, len_eq

Examples:
  "uri contains /wp-admin and method eq POST"
  "header:user-agent not_contains Mozilla"
  "body regex (?i)union\\s+select"
  "len_gt query 200"
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable

from .safe_regex import SafeRegex


@dataclass
class ExprResult:
    matched: bool
    detail: str = ""


def _get_field(ctx: dict[str, Any], name: str) -> str:
    name = name.lower().strip()
    if name.startswith("header:"):
        h = ctx.get("headers_dict") or {}
        return str(h.get(name[7:], h.get(name[7:].title(), "")))
    return str(ctx.get(name, ""))


def _to_num(v: str) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


_OPS: dict[str, Callable] = {}


def _op(name: str):
    def deco(fn):
        _OPS[name] = fn
        return fn
    return deco


@_op("contains")
def _contains(a: str, b: str, **_) -> bool:
    return b.lower() in a.lower()


@_op("not_contains")
def _not_contains(a: str, b: str, **_) -> bool:
    return b.lower() not in a.lower()


@_op("startswith")
def _startswith(a: str, b: str, **_) -> bool:
    return a.lower().startswith(b.lower())


@_op("endswith")
def _endswith(a: str, b: str, **_) -> bool:
    return a.lower().endswith(b.lower())


@_op("eq")
def _eq(a: str, b: str, **_) -> bool:
    return a.lower() == b.lower()


@_op("ne")
def _ne(a: str, b: str, **_) -> bool:
    return a.lower() != b.lower()


@_op("regex")
def _regex(a: str, b: str, timeout_ms: int = 50, **_) -> bool:
    try:
        return SafeRegex(b, timeout_ms=timeout_ms).search(a)
    except Exception:
        return False


@_op("gt")
def _gt(a: str, b: str, **_) -> bool:
    return _to_num(a) > _to_num(b)


@_op("gte")
def _gte(a: str, b: str, **_) -> bool:
    return _to_num(a) >= _to_num(b)


@_op("lt")
def _lt(a: str, b: str, **_) -> bool:
    return _to_num(a) < _to_num(b)


@_op("lte")
def _lte(a: str, b: str, **_) -> bool:
    return _to_num(a) <= _to_num(b)


@_op("len_gt")
def _len_gt(a: str, b: str, **_) -> bool:
    return len(a) > int(_to_num(b))


@_op("len_lt")
def _len_lt(a: str, b: str, **_) -> bool:
    return len(a) < int(_to_num(b))


@_op("len_eq")
def _len_eq(a: str, b: str, **_) -> bool:
    return len(a) == int(_to_num(b))


@_op("exists")
def _exists(a: str, b: str = "", **_) -> bool:
    return bool(a)


@_op("not_exists")
def _not_exists(a: str, b: str = "", **_) -> bool:
    return not bool(a)


@_op("in")
def _in(a: str, b: str, **_) -> bool:
    items = [x.strip().lower() for x in b.split(",")]
    return a.lower() in items


@_op("not_in")
def _not_in(a: str, b: str, **_) -> bool:
    items = [x.strip().lower() for x in b.split(",")]
    return a.lower() not in items


# Tokenise a simple expression: field op value [and/or field op value ...]
_TOKEN_RE = re.compile(
    r"""
    (and|or)                            |
    (header:[a-zA-Z0-9_-]+|[a-zA-Z_][a-zA-Z0-9_]*)  |
    (contains|not_contains|startswith|endswith|eq|ne|regex|
     gt|gte|lt|lte|len_gt|len_lt|len_eq|exists|not_exists|in|not_in) |
    ("[^"]*"|'[^']*'|\S+)
    """,
    re.VERBOSE | re.IGNORECASE,
)


def evaluate_expression(expr: str, ctx: dict[str, Any], timeout_ms: int = 50) -> ExprResult:
    """Evaluate a simple boolean expression against request context."""
    if not expr or not expr.strip():
        return ExprResult(False, "empty")

    tokens = [t[0] or t[1] or t[2] or t[3] for t in _TOKEN_RE.findall(expr)]
    tokens = [t.strip() for t in tokens if t and t.strip()]

    def clean_val(v: str) -> str:
        if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
            return v[1:-1]
        return v

    # Parse into (field, op, value) triples joined by and/or
    parts: list[tuple[str, str, str] | str] = []
    i = 0
    while i < len(tokens):
        t = tokens[i].lower()
        if t in ("and", "or"):
            parts.append(t)
            i += 1
            continue
        if i + 1 >= len(tokens):
            break
        field = tokens[i]
        op = tokens[i + 1].lower()
        if op not in _OPS:
            i += 1
            continue
        # exists / not_exists may have no value
        if op in ("exists", "not_exists"):
            parts.append((field, op, ""))
            i += 2
            continue
        if i + 2 >= len(tokens):
            break
        val = clean_val(tokens[i + 2])
        parts.append((field, op, val))
        i += 3

    if not parts:
        return ExprResult(False, "parse-failed")

    def eval_triple(triple: tuple[str, str, str]) -> bool:
        field, op, val = triple
        left = _get_field(ctx, field)
        fn = _OPS.get(op)
        if not fn:
            return False
        try:
            return bool(fn(left, val, timeout_ms=timeout_ms))
        except Exception:
            return False

    # Left-to-right evaluation with and/or
    result = None
    pending_op = "and"
    for p in parts:
        if isinstance(p, str):
            pending_op = p
            continue
        cur = eval_triple(p)
        if result is None:
            result = cur
        elif pending_op == "and":
            result = result and cur
        else:
            result = result or cur

    return ExprResult(bool(result), "ok")
