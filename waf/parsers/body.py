"""Parse request bodies into inspectable text + structured params.

Supports: JSON (nested), form-urlencoded, multipart (files + fields), XML (flattened).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs


@dataclass
class UploadedFile:
    filename: str
    content_type: str
    data: bytes


@dataclass
class ParsedBody:
    text: str = ""
    params: dict[str, list[str]] = field(default_factory=dict)
    files: list[UploadedFile] = field(default_factory=list)
    param_count: int = 0
    content_type: str = ""


def _flatten_json(obj: Any, prefix: str = "", out: dict[str, list[str]] | None = None) -> dict[str, list[str]]:
    if out is None:
        out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            _flatten_json(v, key, out)
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:100]):
            _flatten_json(v, f"{prefix}[{i}]", out)
    else:
        out.setdefault(prefix or "value", []).append(str(obj)[:4096])
    return out


_XML_TAG = re.compile(r"<([^>/!?]+)[^>]*>([^<]*)</\1>", re.I)


def _flatten_xml(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for m in _XML_TAG.finditer(text[:200_000]):
        out.setdefault(m.group(1).strip(), []).append(m.group(2)[:4096])
    return out


def parse_body(content_type: str, body: bytes, max_upload: int = 10_485_760) -> ParsedBody:
    ct = (content_type or "").split(";")[0].strip().lower()
    result = ParsedBody(content_type=ct)

    if not body:
        return result

    # JSON
    if ct == "application/json" or body[:1] in (b"{", b"["):
        try:
            obj = json.loads(body.decode("utf-8", "replace"))
            result.params = _flatten_json(obj)
            result.param_count = len(result.params)
            result.text = json.dumps(obj)[:500_000]
            return result
        except Exception:
            result.text = body[:500_000].decode("utf-8", "replace")
            return result

    # form-urlencoded
    if ct in ("application/x-www-form-urlencoded", ""):
        try:
            qs = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
            result.params = {k: [v[:4096] for v in vals[:50]] for k, vals in qs.items()}
            result.param_count = sum(len(v) for v in result.params.values())
            result.text = body[:500_000].decode("utf-8", "replace")
            return result
        except Exception:
            pass

    # multipart
    if ct == "multipart/form-data":
        boundary = None
        for part in (content_type or "").split(";"):
            part = part.strip()
            if part.startswith("boundary="):
                boundary = part.split("=", 1)[1].strip().strip('"')
        if boundary:
            return _parse_multipart(body, boundary, max_upload)

    # XML
    if ct in ("application/xml", "text/xml") or body.lstrip()[:5] == b"<?xml":
        text = body[:500_000].decode("utf-8", "replace")
        result.text = text
        result.params = _flatten_xml(text)
        result.param_count = len(result.params)
        return result

    result.text = body[:500_000].decode("utf-8", "replace")
    return result


def _parse_multipart(body: bytes, boundary: str, max_upload: int) -> ParsedBody:
    result = ParsedBody(content_type="multipart/form-data")
    sep = b"--" + boundary.encode()
    parts = body.split(sep)
    raw_parts: list[str] = []
    for part in parts:
        if not part or part in (b"--", b"--\r\n", b"\r\n"):
            continue
        if part.startswith(b"--"):
            continue
        if part.startswith(b"\r\n"):
            part = part[2:]
        elif part.startswith(b"\n"):
            part = part[1:]
        # Accept both CRLF and bare-LF line endings (many servers do); a part we cannot split
        # is still inspected as raw text instead of being silently skipped.
        if b"\r\n\r\n" in part:
            header_blob, data = part.split(b"\r\n\r\n", 1)
        elif b"\n\n" in part:
            header_blob, data = part.split(b"\n\n", 1)
        else:
            raw_parts.append(part[:8192].decode("utf-8", "replace"))
            continue
        data = data.rstrip(b"\r\n")
        headers = header_blob.decode("utf-8", "replace")
        name_m = re.search(r'name="([^"]+)"', headers, re.I)
        file_m = re.search(r'filename="([^"]*)"', headers, re.I)
        ctype_m = re.search(r"Content-Type:\s*(\S+)", headers, re.I)
        name = name_m.group(1) if name_m else "field"
        if file_m:
            fname = file_m.group(1)
            ctype = ctype_m.group(1) if ctype_m else "application/octet-stream"
            if len(data) > max_upload:
                data = data[:max_upload]
            result.files.append(UploadedFile(filename=fname, content_type=ctype, data=data))
            result.params.setdefault(name, []).append(fname)
        else:
            val = data.decode("utf-8", "replace")[:4096]
            result.params.setdefault(name, []).append(val)
        result.param_count += 1
    # Inspectable text: field values + filenames
    chunks = []
    for k, vals in result.params.items():
        for v in vals:
            chunks.append(f"{k}={v}")
    for f in result.files:
        chunks.append(f"file:{f.filename}:{f.content_type}")
        snippet = f.data[:8192].decode("utf-8", "replace")
        if snippet and sum(1 for c in snippet if c.isprintable() or c in "\t\r\n") / len(snippet) >= 0.85:
            chunks.append(f"filecontent={snippet}")
    chunks.extend(raw_parts)
    result.text = "\n".join(chunks)[:500_000]
    return result
