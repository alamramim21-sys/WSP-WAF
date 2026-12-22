"""API Schema validation (OpenAPI 3.x subset).

Validates:
  - Path exists (including path templates)
  - Method allowed
  - Required headers / query params
  - Content-Type
  - JSON body: required fields, primitive types, nested objects/arrays (one level deep+)
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

log = logging.getLogger("wsp.api.schema")


@dataclass
class SchemaFinding:
    severity: str
    reason: str
    score: int = 3


@dataclass
class SchemaResult:
    ok: bool = True
    findings: list[SchemaFinding] = field(default_factory=list)
    score: int = 0

    def add(self, severity: str, reason: str, score: int = 3) -> None:
        self.findings.append(SchemaFinding(severity, reason, score))
        self.score += score
        if severity in ("HIGH", "CRITICAL"):
            self.ok = False


def _check_type(value: Any, expected: str) -> bool:
    expected = (expected or "").lower()
    if expected in ("string", "str"):
        return isinstance(value, str)
    if expected in ("integer", "int"):
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "null":
        return value is None
    return True  # unknown type — do not fail


def _validate_object(data: dict, schema: dict, path: str, result: SchemaResult, depth: int = 0) -> None:
    if depth > 6:
        return
    required = schema.get("required") or []
    props = schema.get("properties") or {}
    if not isinstance(data, dict):
        result.add("HIGH", f"type-mismatch:{path}:expected-object", 4)
        return
    for field in required:
        if field not in data:
            result.add("MEDIUM", f"missing-json-field:{path}.{field}" if path else f"missing-json-field:{field}", 2)
    for key, prop_schema in props.items():
        if key not in data:
            continue
        val = data[key]
        p = f"{path}.{key}" if path else key
        typ = prop_schema.get("type")
        if typ and not _check_type(val, typ):
            result.add("MEDIUM", f"type-mismatch:{p}:expected-{typ}", 2)
            continue
        if typ == "object" and isinstance(val, dict):
            _validate_object(val, prop_schema, p, result, depth + 1)
        elif typ == "array" and isinstance(val, list):
            items = prop_schema.get("items") or {}
            item_type = items.get("type")
            for i, item in enumerate(val[:50]):
                ip = f"{p}[{i}]"
                if item_type and not _check_type(item, item_type):
                    result.add("LOW", f"type-mismatch:{ip}:expected-{item_type}", 1)
                if item_type == "object" and isinstance(item, dict):
                    _validate_object(item, items, ip, result, depth + 1)


class APISchemaValidator:
    def __init__(self) -> None:
        self.spec: dict[str, Any] = {}
        self.paths: dict[str, Any] = {}
        self.loaded = False
        self.path: str = ""

    def load(self, path: str) -> bool:
        p = Path(path)
        if not p.is_file():
            log.warning("API schema file not found: %s", path)
            self.loaded = False
            return False
        try:
            text = p.read_text(encoding="utf-8")
            if p.suffix in (".yaml", ".yml"):
                self.spec = yaml.safe_load(text) or {}
            else:
                self.spec = json.loads(text)
            self.paths = self.spec.get("paths") or {}
            self.loaded = True
            self.path = str(p)
            log.info("API schema loaded: %d paths from %s", len(self.paths), path)
            return True
        except Exception as exc:
            log.error("Failed to load API schema: %s", exc)
            self.loaded = False
            return False

    def _match_path(self, req_path: str) -> tuple[str, dict] | None:
        if req_path in self.paths:
            return req_path, self.paths[req_path]
        for tmpl, item in self.paths.items():
            pattern = re.sub(r"\{[^}]+\}", r"[^/]+", tmpl)
            pattern = "^" + pattern + "$"
            if re.match(pattern, req_path):
                return tmpl, item
        return None

    def validate(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        query: str,
        body_text: str,
    ) -> SchemaResult:
        r = SchemaResult()
        if not self.loaded:
            return r

        method = method.upper()
        headers_l = {k.lower(): v for k, v in headers.items()}

        matched = self._match_path(path)
        if not matched:
            r.add("LOW", f"path-not-in-schema:{path}", 1)
            return r

        tmpl, path_item = matched
        op = path_item.get(method.lower()) or path_item.get(method)
        if not op:
            r.add("HIGH", f"method-not-allowed:{method}:{tmpl}", 5)
            return r

        for param in op.get("parameters") or []:
            if not param.get("required"):
                continue
            name = param.get("name", "")
            loc = param.get("in", "")
            if loc == "header" and name.lower() not in headers_l:
                r.add("MEDIUM", f"missing-header:{name}", 3)
            elif loc == "query":
                if f"{name}=" not in query and not re.search(rf"[?&]{re.escape(name)}(=|&|$)", f"?{query}"):
                    r.add("MEDIUM", f"missing-query:{name}", 3)

        rb = op.get("requestBody") or {}
        if method in ("POST", "PUT", "PATCH"):
            content = rb.get("content") or {}
            ct = headers_l.get("content-type", "").split(";")[0].strip().lower()
            if content and ct:
                if ct not in content and not any(ct.startswith(k.split(";")[0]) for k in content):
                    r.add("MEDIUM", f"content-type-mismatch:{ct}", 3)
            if rb.get("required") and not (body_text or "").strip():
                r.add("HIGH", "missing-body", 4)

            json_content = content.get("application/json") or content.get("application/*+json")
            if json_content and (body_text or "").strip():
                try:
                    data = json.loads(body_text)
                except json.JSONDecodeError:
                    r.add("HIGH", "invalid-json-body", 4)
                    return r
                schema = json_content.get("schema") or {}
                if schema.get("type") == "object" or schema.get("properties") or schema.get("required"):
                    if not isinstance(data, dict):
                        r.add("HIGH", "type-mismatch:body:expected-object", 4)
                    else:
                        _validate_object(data, schema, "", r)
                elif schema.get("type") == "array":
                    if not isinstance(data, list):
                        r.add("HIGH", "type-mismatch:body:expected-array", 4)
        return r


_validator = APISchemaValidator()


def get_schema_validator() -> APISchemaValidator:
    return _validator


def init_schema_validator(path: str) -> bool:
    return _validator.load(path)
