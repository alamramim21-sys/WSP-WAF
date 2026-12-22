"""Self-hosted Edge Functions — sandboxed JS-like expressions + Python hooks.

Production hardening should use V8 isolates / WASM (QuickJS, Wasmtime).
This module provides a *safe subset* evaluator and registration API so
operators can attach per-route logic without giving Cloudflare their code.
"""
from __future__ import annotations

import ast
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable

log = logging.getLogger("wsp.edge.functions")

# Allowed AST nodes for safe Python expressions
_ALLOWED = (
    ast.Expression, ast.BoolOp, ast.BinOp, ast.UnaryOp, ast.Compare,
    ast.Name, ast.Load, ast.Constant, ast.And, ast.Or, ast.Not,
    ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn,
    ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Mod,
    ast.List, ast.Tuple, ast.Dict, ast.Subscript, ast.Slice,
    ast.IfExp, ast.Call,  # limited calls
)

_ALLOWED_FUNCS = {"len", "str", "int", "float", "bool", "min", "max", "abs"}


class SafeEvalError(Exception):
    pass


def _validate_ast(node: ast.AST) -> None:
    for child in ast.walk(node):
        if not isinstance(child, _ALLOWED):
            raise SafeEvalError(f"disallowed node: {type(child).__name__}")
        if isinstance(child, ast.Call):
            if not isinstance(child.func, ast.Name) or child.func.id not in _ALLOWED_FUNCS:
                raise SafeEvalError("disallowed call")


def safe_eval(expr: str, ctx: dict[str, Any]) -> Any:
    if len(expr) > 2000:
        raise SafeEvalError("expression too long")
    tree = ast.parse(expr, mode="eval")
    _validate_ast(tree)
    # reject huge constant multiplications (memory DoS)
    for node in ast.walk(tree):
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            for side in (node.left, node.right):
                if isinstance(side, ast.Constant) and isinstance(side.value, int) and side.value > 10_000:
                    raise SafeEvalError("constant too large")
                if isinstance(side, ast.Constant) and isinstance(side.value, str) and len(side.value) > 1000:
                    raise SafeEvalError("string constant too large")
    code = compile(tree, "<edge-fn>", "eval")
    safe_builtins = {k: __builtins__[k] if isinstance(__builtins__, dict) else getattr(__builtins__, k) for k in _ALLOWED_FUNCS}
    return eval(code, {"__builtins__": safe_builtins}, ctx)  # noqa: S307 — AST-validated


@dataclass
class EdgeFunction:
    id: str
    route_prefix: str
    expression: str  # must return dict with optional block/challenge/headers
    enabled: bool = True


@dataclass
class EdgeResult:
    block: bool = False
    challenge: bool = False
    headers: dict[str, str] = field(default_factory=dict)
    reason: str = ""
    data: dict[str, Any] = field(default_factory=dict)


class EdgeRuntime:
    def __init__(self) -> None:
        self.functions: list[EdgeFunction] = []

    def register(self, fn: EdgeFunction) -> None:
        self.functions.append(fn)

    def load_list(self, items: list[dict[str, Any]]) -> None:
        self.functions.clear()
        for raw in items:
            self.register(EdgeFunction(
                id=str(raw["id"]),
                route_prefix=str(raw.get("route_prefix") or "/"),
                expression=str(raw["expression"]),
                enabled=bool(raw.get("enabled", True)),
            ))

    def run(self, path: str, ctx: dict[str, Any]) -> EdgeResult:
        out = EdgeResult()
        for fn in self.functions:
            if not fn.enabled or not path.startswith(fn.route_prefix):
                continue
            try:
                val = safe_eval(fn.expression, dict(ctx))
                if not isinstance(val, dict):
                    continue
                if val.get("block"):
                    out.block = True
                    out.reason = str(val.get("reason") or f"edge-fn:{fn.id}")
                if val.get("challenge"):
                    out.challenge = True
                if isinstance(val.get("headers"), dict):
                    out.headers.update({str(k): str(v) for k, v in val["headers"].items()})
                out.data[fn.id] = val
            except Exception as exc:
                log.debug("edge fn %s failed: %s", fn.id, exc)
        return out


_runtime = EdgeRuntime()


def get_edge_runtime() -> EdgeRuntime:
    return _runtime
