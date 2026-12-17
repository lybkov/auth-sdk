"""Storage protocol definitions for credentials, sessions, OAuth state, locks, and deletion."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Protocol

from ..models.registration import RegistrationState
from ..models.session import AuthorizationRequest, LocalSession


def refresh_token_digest(refresh_token: str) -> str:
    return hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class RotationRecord:
    owner: str
    old_refresh_digest: str
    started_at: datetime
    lease_expires_at: datetime
    completed: bool = False
    completed_version: int | None = None
    operation_id: str | None = None
    source_generation: int = 1
    protocol_version: str = "1.0"
    binding_key_id: str | None = None
    operation_status: str = "pending"
    attempts: int = 0


@dataclass(frozen=True, slots=True)
class RotationClaim:
    status: Literal["acquired", "completed", "in_progress", "stale", "missing"]
    session: LocalSession | None = None
    record: RotationRecord | None = None


class CredentialsStore(Protocol):
    """Persistent store for application registration state and OAuth credentials."""

    def load(self) -> RegistrationState | None: ...

    def save(self, state: RegistrationState, *, expected_version: int | None = None) -> None: ...

    def update(
        self, updater: Callable[[RegistrationState | None], RegistrationState]
    ) -> RegistrationState: ...


RegistrationStore = CredentialsStore


class AsyncCredentialsStore(Protocol):
    """Asynchronous persistent store for application registration state and OAuth credentials."""

    async def load(self) -> RegistrationState | None: ...

    async def save(
        self, state: RegistrationState, *, expected_version: int | None = None
    ) -> None: ...

    async def update(
        self, updater: Callable[[RegistrationState | None], RegistrationState]
    ) -> RegistrationState: ...


AsyncRegistrationStore = AsyncCredentialsStore


class PendingAuthorizationStore(Protocol):
    def put(self, request: AuthorizationRequest) -> None: ...

    def consume(self, state: str) -> AuthorizationRequest | None: ...


class AsyncPendingAuthorizationStore(Protocol):
    async def put(self, request: AuthorizationRequest) -> None: ...

    async def consume(self, state: str) -> AuthorizationRequest | None: ...


class ReplayGuard(Protocol):
    def consume(self, jti: str, expires_at: datetime) -> bool:
        """Return True exactly once for a jti until expiry."""
        ...


class AsyncReplayGuard(Protocol):
    async def consume(self, jti: str, expires_at: datetime) -> bool: ...


class BackChannelOperationStore(Protocol):
    def begin(self, jti: str, expires_at: datetime) -> str: ...

    def complete(self, jti: str) -> None: ...

    def abandon(self, jti: str) -> None: ...


class AsyncBackChannelOperationStore(Protocol):
    async def begin(self, jti: str, expires_at: datetime) -> str: ...

    async def complete(self, jti: str) -> None: ...

    async def abandon(self, jti: str) -> None: ...


class SessionStore(Protocol):
    supports_durable_refresh_recovery: bool

    def create(self, session: LocalSession) -> None: ...

    def get(self, session_id: str) -> LocalSession | None: ...

    def replace(self, session: LocalSession, *, expected_version: int) -> bool: ...

    def delete(self, session_id: str) -> None: ...

    def revoke_matching(self, subject: str | None, sid: str | None) -> int: ...

    def begin_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        lease_ttl_seconds: float,
        operation_id: str | None = None,
        source_generation: int = 1,
        protocol_version: str = "1.0",
        binding_key_id: str | None = None,
    ) -> RotationClaim: ...

    def complete_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        updated: LocalSession,
    ) -> bool: ...

    def abandon_rotation(self, session_id: str, *, owner: str) -> None: ...


class AsyncSessionStore(Protocol):
    supports_durable_refresh_recovery: bool

    async def create(self, session: LocalSession) -> None: ...

    async def get(self, session_id: str) -> LocalSession | None: ...

    async def replace(self, session: LocalSession, *, expected_version: int) -> bool: ...

    async def delete(self, session_id: str) -> None: ...

    async def revoke_matching(self, subject: str | None, sid: str | None) -> int: ...

    async def begin_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        lease_ttl_seconds: float,
        operation_id: str | None = None,
        source_generation: int = 1,
        protocol_version: str = "1.0",
        binding_key_id: str | None = None,
    ) -> RotationClaim: ...

    async def complete_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        updated: LocalSession,
    ) -> bool: ...

    async def abandon_rotation(self, session_id: str, *, owner: str) -> None: ...


class DistributedLock(Protocol):
    def acquire(self, key: str, owner: str, ttl_seconds: float) -> bool: ...

    def release(self, key: str, owner: str) -> bool: ...


class AsyncDistributedLock(Protocol):
    async def acquire(self, key: str, owner: str, ttl_seconds: float) -> bool: ...

    async def release(self, key: str, owner: str) -> bool: ...


def resolve_rotation_operation(
    existing: RotationRecord | None,
    *,
    owner: str,
    old_refresh_digest: str,
    started_at: datetime,
    lease_expires_at: datetime,
    operation_id: str | None = None,
    source_generation: int = 1,
    protocol_version: str = "1.0",
    binding_key_id: str | None = None,
) -> RotationRecord:
    """Create a RotationRecord, preserving operation_id across crashed/expired leases."""
    if (
        existing is not None
        and not existing.completed
        and existing.old_refresh_digest == old_refresh_digest
        and existing.operation_id is not None
    ):
        return RotationRecord(
            owner=owner,
            old_refresh_digest=old_refresh_digest,
            started_at=started_at,
            lease_expires_at=lease_expires_at,
            completed=False,
            completed_version=None,
            operation_id=existing.operation_id,
            source_generation=existing.source_generation,
            protocol_version=existing.protocol_version,
            binding_key_id=binding_key_id or existing.binding_key_id,
            operation_status="in_flight",
            attempts=existing.attempts + 1,
        )
    return RotationRecord(
        owner=owner,
        old_refresh_digest=old_refresh_digest,
        started_at=started_at,
        lease_expires_at=lease_expires_at,
        completed=False,
        completed_version=None,
        operation_id=operation_id,
        source_generation=source_generation,
        protocol_version=protocol_version,
        binding_key_id=binding_key_id,
        operation_status="in_flight" if operation_id is not None else "pending",
        attempts=1,
    )

    async def release(self, key: str, owner: str) -> bool: ...


class DataDeletionStore(Protocol):
    """Idempotency and replay store for Data Deletion Contract 1.0."""

    def consume_jti(self, jti: str, expires_at: datetime) -> bool: ...

    def get_receipt(self, request_id: str) -> dict[str, object] | None: ...

    def save_receipt(self, request_id: str, receipt: dict[str, object]) -> None: ...


class AsyncDataDeletionStore(Protocol):
    async def consume_jti(self, jti: str, expires_at: datetime) -> bool: ...

    async def get_receipt(self, request_id: str) -> dict[str, object] | None: ...

    async def save_receipt(self, request_id: str, receipt: dict[str, object]) -> None: ...
