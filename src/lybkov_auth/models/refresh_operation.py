"""Persistent Refresh Recovery operation state model."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from .common import parse_datetime, utcnow

RefreshOperationStatus = Literal[
    "pending",
    "in_flight",
    "recovered",
    "completed",
    "expired",
    "revoked",
    "rejected",
]


@dataclass(frozen=True, slots=True)
class RefreshOperationState:
    operation_id: str
    session_id: str
    source_generation: int
    source_refresh_digest: str
    status: RefreshOperationStatus = "pending"
    protocol_version: str = "1.0"
    binding_key_id: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    attempts: int = 0

    def to_dict(self) -> dict[str, Any]:
        now = utcnow()
        return {
            "operation_id": self.operation_id,
            "session_id": self.session_id,
            "source_generation": self.source_generation,
            "source_refresh_digest": self.source_refresh_digest,
            "status": self.status,
            "protocol_version": self.protocol_version,
            "binding_key_id": self.binding_key_id,
            "created_at": (self.created_at or now).isoformat(),
            "updated_at": (self.updated_at or now).isoformat(),
            "attempts": self.attempts,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> RefreshOperationState:
        return cls(
            operation_id=str(payload["operation_id"]),
            session_id=str(payload["session_id"]),
            source_generation=int(payload.get("source_generation", 1)),
            source_refresh_digest=str(payload["source_refresh_digest"]),
            status=payload.get("status", "pending"),
            protocol_version=str(payload.get("protocol_version", "1.0")),
            binding_key_id=(
                str(payload["binding_key_id"])
                if payload.get("binding_key_id") is not None
                else None
            ),
            created_at=parse_datetime(payload.get("created_at")),
            updated_at=parse_datetime(payload.get("updated_at")),
            attempts=int(payload.get("attempts", 0)),
        )
