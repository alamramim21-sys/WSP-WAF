"""Privacy-minimal models for discovered API endpoints."""
from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
from typing import Any


@dataclass(frozen=True, slots=True)
class EndpointKey:
    host: str
    method: str
    path_template: str

    @property
    def endpoint_id(self) -> str:
        raw = "\0".join((self.host, self.method, self.path_template))
        return sha256(raw.encode("utf-8")).hexdigest()


@dataclass(slots=True)
class EndpointStats:
    key: EndpointKey
    count: int
    first_seen: int
    last_seen: int
    content_types: dict[str, int] = field(default_factory=dict)
    status_classes: dict[str, int] = field(default_factory=dict)
    signals: dict[str, bool] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "host": self.key.host,
            "method": self.key.method,
            "path_template": self.key.path_template,
            "count": self.count,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "content_types": dict(self.content_types),
            "status_classes": dict(self.status_classes),
            "signals": dict(self.signals),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EndpointStats":
        return cls(
            key=EndpointKey(
                host=str(data["host"]),
                method=str(data["method"]),
                path_template=str(data["path_template"]),
            ),
            count=int(data["count"]),
            first_seen=int(data["first_seen"]),
            last_seen=int(data["last_seen"]),
            content_types={str(k): int(v) for k, v in (data.get("content_types") or {}).items()},
            status_classes={str(k): int(v) for k, v in (data.get("status_classes") or {}).items()},
            signals={str(k): bool(v) for k, v in (data.get("signals") or {}).items()},
        )
