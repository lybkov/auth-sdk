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


class DataDeletionStore(Protocol):
    """Idempotency and replay store for Data Deletion Contract 1.0."""

    def consume_jti(self, jti: str, expires_at: datetime) -> bool: ...

    def get_receipt(self, request_id: str) -> dict[str, object] | None: ...

    def save_receipt(self, request_id: str, receipt: dict[str, object]) -> None: ...


class AsyncDataDeletionStore(Protocol):
    async def consume_jti(self, jti: str, expires_at: datetime) -> bool: ...

    async def get_receipt(self, request_id: str) -> dict[str, object] | None: ...

    async def save_receipt(self, request_id: str, receipt: dict[str, object]) -> None: ...
