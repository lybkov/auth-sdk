"""Data Deletion Contract 1.0 models."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

RetentionCategory = Literal[
    "account",
    "settings",
    "files",
    "content",
    "activity",
    "cache",
    "search_index",
    "vector_index",
    "background_jobs",
    "sessions",
    "backups",
]

RetentionReason = Literal["legal_obligation", "mandatory_technical_retention"]

DeletionStatus = Literal[
    "accepted",
    "processing",
    "completed",
    "partially_completed",
    "failed",
]

DeletionErrorCode = Literal[
    "deletion_failed",
    "restore_protection_failed",
    "unsupported_category",
]


@dataclass(frozen=True, slots=True)
class DeletionRetention:
    category: RetentionCategory
    reason: RetentionReason
    retain_until: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "reason": self.reason,
            "retain_until": self.retain_until.isoformat(),
        }


@dataclass(frozen=True, slots=True)
class DeletionResult:
    personal_data_deleted: bool
    sessions_revoked: bool
    backup_restore_protected: bool
    retained: tuple[DeletionRetention, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "personal_data_deleted": self.personal_data_deleted,
            "sessions_revoked": self.sessions_revoked,
            "backup_restore_protected": self.backup_restore_protected,
            "retained": [item.to_dict() for item in self.retained],
        }


@dataclass(frozen=True, slots=True)
class DeletionRequest:
    request_id: str
    user_id: str
    application_id: str
    idempotency_key: str
    generation: int
    requested_at: datetime
    jti: str
    issuer: str
    audience: str
    raw_claims: Mapping[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True, slots=True)
class DeletionStatusReport:
    request_id: str
    idempotency_key: str
    sequence: int
    status: DeletionStatus
    result: DeletionResult | None = None
    error: DeletionErrorCode | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "request_id": self.request_id,
            "idempotency_key": self.idempotency_key,
            "sequence": self.sequence,
            "status": self.status,
        }
        if self.result is not None:
            payload["result"] = self.result.to_dict()
        if self.error is not None:
            payload["error"] = self.error
        return payload


@dataclass(frozen=True, slots=True)
class DeletionReadiness:
    ready: bool
    contract_version: str = "1.0"

    def to_dict(self) -> dict[str, Any]:
        return {
            "ready": self.ready,
            "contract_version": self.contract_version,
        }
