"""In-memory storage adapters for testing and single-process development.

Warning: In-memory stores are NOT safe for multi-process production deployments.
"""

from __future__ import annotations

import asyncio
import json
import os
import threading
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import datetime, timedelta

from ..config import SecretValue
from ..exceptions import StateConflictError, StateError
from ..models.common import utcnow
from ..models.registration import RegistrationState
from ..models.session import AuthorizationRequest, LocalSession
from .crypto import StorageCipher, StorageKeyRing
from .interfaces import (
    RotationClaim,
    RotationRecord,
    refresh_token_digest,
    resolve_rotation_operation,
)


def _memory_cipher(
    encryption_key: SecretValue | bytes | None,
    *,
    previous_keys: Sequence[SecretValue | bytes] = (),
    keyring: StorageKeyRing | None = None,
) -> StorageCipher:
    if keyring is not None:
        return StorageCipher(keyring=keyring, require_key=True)
    if encryption_key is not None:
        return StorageCipher(encryption_key, previous_keys=previous_keys, require_key=True)
    return StorageCipher(os.urandom(32), previous_keys=previous_keys, require_key=True)


class InMemoryCredentialsStore:
    def __init__(
        self,
        initial: RegistrationState | None = None,
        *,
        encryption_key: SecretValue | bytes | None = None,
        previous_keys: Sequence[SecretValue | bytes] = (),
        keyring: StorageKeyRing | None = None,
    ) -> None:
        self._cipher = _memory_cipher(encryption_key, previous_keys=previous_keys, keyring=keyring)
        self._state_enc: str | None = None
        self._lock = threading.RLock()
        if initial is not None:
            self._state_enc = self._encrypt(initial)

    def _encrypt(self, state: RegistrationState) -> str:
        return self._cipher.encrypt_text(
            json.dumps(state.to_storage_dict(), separators=(",", ":")), aad="mem:cred"
        )

    def _decrypt(self) -> RegistrationState | None:
        if self._state_enc is None:
            return None
        raw = self._cipher.decrypt_text(self._state_enc, aad="mem:cred")
        return RegistrationState.from_storage_dict(json.loads(raw))

    def load(self) -> RegistrationState | None:
        with self._lock:
            return self._decrypt()

    def save(self, state: RegistrationState, *, expected_version: int | None = None) -> None:
        with self._lock:
            current = self._decrypt()
            prev_ver = current.version if current is not None else 0
            if expected_version is not None and prev_ver != expected_version:
                raise StateConflictError("credentials state version conflict")
            state.version = prev_ver + 1
            self._state_enc = self._encrypt(state)

    def update(
        self, updater: Callable[[RegistrationState | None], RegistrationState]
    ) -> RegistrationState:
        with self._lock:
            current = self._decrypt()
            prev_ver = current.version if current is not None else 0
            updated = updater(current)
            updated.version = prev_ver + 1
            self._state_enc = self._encrypt(updated)
            return updated


InMemoryRegistrationStore = InMemoryCredentialsStore


class InMemoryPendingAuthorizationStore:
    def __init__(
        self,
        *,
        encryption_key: SecretValue | bytes | None = None,
        previous_keys: Sequence[SecretValue | bytes] = (),
        keyring: StorageKeyRing | None = None,
    ) -> None:
        self._cipher = _memory_cipher(encryption_key, previous_keys=previous_keys, keyring=keyring)
        self._items: dict[str, str] = {}
        self._lock = threading.Lock()

    def _encode(self, request: AuthorizationRequest) -> str:
        return self._cipher.encrypt_text(
            json.dumps(request.to_dict(), separators=(",", ":")),
            aad=f"mem:pending:{request.state}",
        )

    def _decode(self, state: str, raw: str) -> AuthorizationRequest:
        return AuthorizationRequest.from_dict(
            json.loads(self._cipher.decrypt_text(raw, aad=f"mem:pending:{state}"))
        )

    def put(self, request: AuthorizationRequest) -> None:
        with self._lock:
            self._purge()
            if request.state in self._items:
                raise StateError("authorization state collision")
            self._items[request.state] = self._encode(request)

    def consume(self, state: str) -> AuthorizationRequest | None:
        with self._lock:
            self._purge()
            raw = self._items.pop(state, None)
            return self._decode(state, raw) if raw is not None else None

    def _purge(self) -> None:
        now = utcnow()
        for key in [k for k, v in list(self._items.items()) if self._decode(k, v).is_expired(now)]:
            self._items.pop(key, None)

    def __len__(self) -> int:
        with self._lock:
            self._purge()
            return len(self._items)


class AsyncInMemoryPendingAuthorizationStore:
    def __init__(
        self,
        *,
        encryption_key: SecretValue | bytes | None = None,
        previous_keys: Sequence[SecretValue | bytes] = (),
        keyring: StorageKeyRing | None = None,
    ) -> None:
        self._sync = InMemoryPendingAuthorizationStore(
            encryption_key=encryption_key, previous_keys=previous_keys, keyring=keyring
        )
        self._lock: asyncio.Lock | None = None

    def _guard(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def put(self, request: AuthorizationRequest) -> None:
        async with self._guard():
            self._sync.put(request)

    async def consume(self, state: str) -> AuthorizationRequest | None:
        async with self._guard():
            return self._sync.consume(state)


class InMemoryReplayGuard:
    def __init__(self) -> None:
        self._seen: dict[str, datetime] = {}
        self._lock = threading.Lock()

    def consume(self, jti: str, expires_at: datetime) -> bool:
        with self._lock:
            now = utcnow()
            for k in [k for k, exp in self._seen.items() if exp <= now]:
                self._seen.pop(k, None)
            if jti in self._seen:
                return False
            self._seen[jti] = expires_at
            return True


class AsyncInMemoryReplayGuard:
    def __init__(self) -> None:
        self._seen: dict[str, datetime] = {}
        self._lock: asyncio.Lock | None = None

    def _guard(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def consume(self, jti: str, expires_at: datetime) -> bool:
        async with self._guard():
            now = utcnow()
            for k in [k for k, exp in self._seen.items() if exp <= now]:
                self._seen.pop(k, None)
            if jti in self._seen:
                return False
            self._seen[jti] = expires_at
            return True


class InMemoryBackChannelStore:
    def __init__(self) -> None:
        self._items: dict[str, tuple[str, datetime]] = {}
        self._lock = threading.Lock()

    def begin(self, jti: str, expires_at: datetime) -> str:
        with self._lock:
            now = utcnow()
            for k in [k for k, (_, exp) in self._items.items() if exp <= now]:
                self._items.pop(k, None)
            existing = self._items.get(jti)
            if existing is not None and existing[1] > now:
                return existing[0]
            self._items[jti] = ("in_progress", expires_at)
            return "started"

    def complete(self, jti: str) -> None:
        with self._lock:
            expiry = self._items.get(jti, ("in_progress", utcnow()))[1]
            self._items[jti] = ("completed", expiry)

    def abandon(self, jti: str) -> None:
        with self._lock:
            existing = self._items.get(jti)
            if existing is not None and existing[0] == "in_progress":
                self._items.pop(jti, None)


class AsyncInMemoryBackChannelStore:
    def __init__(self) -> None:
        self._items: dict[str, tuple[str, datetime]] = {}
        self._lock: asyncio.Lock | None = None

    def _guard(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def begin(self, jti: str, expires_at: datetime) -> str:
        async with self._guard():
            now = utcnow()
            for k in [k for k, (_, exp) in self._items.items() if exp <= now]:
                self._items.pop(k, None)
            existing = self._items.get(jti)
            if existing is not None and existing[1] > now:
                return existing[0]
            self._items[jti] = ("in_progress", expires_at)
            return "started"

    async def complete(self, jti: str) -> None:
        async with self._guard():
            expiry = self._items.get(jti, ("in_progress", utcnow()))[1]
            self._items[jti] = ("completed", expiry)

    async def abandon(self, jti: str) -> None:
        async with self._guard():
            existing = self._items.get(jti)
            if existing is not None and existing[0] == "in_progress":
                self._items.pop(jti, None)


def _session_matches(session: LocalSession, subject: str | None, sid: str | None) -> bool:
    if subject and session.user.subject != subject:
        return False
    if sid and session.user.session_id != sid:
        return False
    return bool(subject or sid)


class InMemorySessionStore:
    def __init__(
        self,
        *,
        allow_in_memory_recovery: bool = False,
        encryption_key: SecretValue | bytes | None = None,
        previous_keys: Sequence[SecretValue | bytes] = (),
        keyring: StorageKeyRing | None = None,
    ) -> None:
        self.supports_durable_refresh_recovery = allow_in_memory_recovery
        self._cipher = _memory_cipher(encryption_key, previous_keys=previous_keys, keyring=keyring)
        self._sessions: dict[str, str] = {}
        self._rotations: dict[str, RotationRecord] = {}
        self._lock = threading.RLock()

    def _encode(self, session: LocalSession) -> str:
        return self._cipher.encrypt_text(
            json.dumps(session.to_dict(), separators=(",", ":")),
            aad=f"mem:sess:{session.id}",
        )

    def _decode(self, session_id: str, raw: str) -> LocalSession:
        return LocalSession.from_dict(
            json.loads(self._cipher.decrypt_text(raw, aad=f"mem:sess:{session_id}"))
        )

    def create(self, session: LocalSession) -> None:
        with self._lock:
            self._purge()
            if session.id in self._sessions:
                raise StateError("session id collision")
            self._sessions[session.id] = self._encode(session)

    def get(self, session_id: str) -> LocalSession | None:
        with self._lock:
            self._purge()
            raw = self._sessions.get(session_id)
            return self._decode(session_id, raw) if raw is not None else None

    def replace(self, session: LocalSession, *, expected_version: int) -> bool:
        with self._lock:
            self._purge()
            raw = self._sessions.get(session.id)
            if raw is None:
                return False
            current = self._decode(session.id, raw)
            if current.version != expected_version:
                return False
            self._sessions[session.id] = self._encode(session)
            return True

    def delete(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)
            self._rotations.pop(session_id, None)

    def revoke_matching(self, subject: str | None, sid: str | None) -> int:
        with self._lock:
            self._purge()
            targets = [
                key
                for key, raw in self._sessions.items()
                if _session_matches(self._decode(key, raw), subject, sid)
            ]
            for key in targets:
                self._sessions.pop(key, None)
                self._rotations.pop(key, None)
            return len(targets)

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
    ) -> RotationClaim:
        with self._lock:
            self._purge()
            now = utcnow()
            raw = self._sessions.get(session_id)
            if raw is None:
                return RotationClaim(status="missing")
            current = self._decode(session_id, raw)
            current_digest = (
                refresh_token_digest(current.tokens.refresh_token)
                if current.tokens.refresh_token
                else None
            )
            if current_digest != old_refresh_digest:
                return RotationClaim(status="stale", session=current)
            existing = self._rotations.get(session_id)
            if existing is not None:
                if existing.completed and existing.old_refresh_digest == old_refresh_digest:
                    return RotationClaim(status="completed", session=current, record=existing)
                if not existing.completed and existing.lease_expires_at > now:
                    return RotationClaim(status="in_progress", session=current, record=existing)
            record = resolve_rotation_operation(
                existing,
                owner=owner,
                old_refresh_digest=old_refresh_digest,
                started_at=now,
                lease_expires_at=now + timedelta(seconds=lease_ttl_seconds),
                operation_id=operation_id,
                source_generation=source_generation,
                protocol_version=protocol_version,
                binding_key_id=binding_key_id,
            )
            self._rotations[session_id] = record
            return RotationClaim(status="acquired", session=current, record=record)

    def complete_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        updated: LocalSession,
    ) -> bool:
        with self._lock:
            now = utcnow()
            record = self._rotations.get(session_id)
            raw = self._sessions.get(session_id)
            if (
                record is None
                or raw is None
                or record.owner != owner
                or record.completed
                or record.lease_expires_at <= now
                or record.old_refresh_digest != old_refresh_digest
            ):
                return False
            current = self._decode(session_id, raw)
            current_digest = (
                refresh_token_digest(current.tokens.refresh_token)
                if current.tokens.refresh_token
                else None
            )
            if current_digest != old_refresh_digest:
                return False
            self._sessions[session_id] = self._encode(updated)
            self._rotations[session_id] = replace(
                record,
                completed=True,
                completed_version=updated.version,
                operation_status="completed",
            )
            return True

    def abandon_rotation(self, session_id: str, *, owner: str) -> None:
        with self._lock:
            record = self._rotations.get(session_id)
            if record is not None and record.owner == owner and not record.completed:
                self._rotations.pop(session_id, None)

    def _purge(self) -> None:
        now = utcnow()
        for k in [
            k for k, raw in list(self._sessions.items()) if self._decode(k, raw).is_expired(now)
        ]:
            self._sessions.pop(k, None)
            self._rotations.pop(k, None)


class AsyncInMemorySessionStore:
    def __init__(
        self,
        *,
        allow_in_memory_recovery: bool = False,
        encryption_key: SecretValue | bytes | None = None,
        previous_keys: Sequence[SecretValue | bytes] = (),
        keyring: StorageKeyRing | None = None,
    ) -> None:
        self.supports_durable_refresh_recovery = allow_in_memory_recovery
        self._sync = InMemorySessionStore(
            allow_in_memory_recovery=allow_in_memory_recovery,
            encryption_key=encryption_key,
            previous_keys=previous_keys,
            keyring=keyring,
        )
        self._lock: asyncio.Lock | None = None

    def _guard(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def create(self, session: LocalSession) -> None:
        async with self._guard():
            self._sync.create(session)

    async def get(self, session_id: str) -> LocalSession | None:
        async with self._guard():
            return self._sync.get(session_id)

    async def replace(self, session: LocalSession, *, expected_version: int) -> bool:
        async with self._guard():
            return self._sync.replace(session, expected_version=expected_version)

    async def delete(self, session_id: str) -> None:
        async with self._guard():
            self._sync.delete(session_id)

    async def revoke_matching(self, subject: str | None, sid: str | None) -> int:
        async with self._guard():
            return self._sync.revoke_matching(subject, sid)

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
    ) -> RotationClaim:
        async with self._guard():
            return self._sync.begin_rotation(
                session_id,
                owner=owner,
                old_refresh_digest=old_refresh_digest,
                lease_ttl_seconds=lease_ttl_seconds,
                operation_id=operation_id,
                source_generation=source_generation,
                protocol_version=protocol_version,
                binding_key_id=binding_key_id,
            )

    async def complete_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        updated: LocalSession,
    ) -> bool:
        async with self._guard():
            return self._sync.complete_rotation(
                session_id,
                owner=owner,
                old_refresh_digest=old_refresh_digest,
                updated=updated,
            )

    async def abandon_rotation(self, session_id: str, *, owner: str) -> None:
        async with self._guard():
            self._sync.abandon_rotation(session_id, owner=owner)


class InMemoryDataDeletionStore:
    def __init__(self) -> None:
        self._replay = InMemoryReplayGuard()
        self._receipts: dict[str, dict[str, object]] = {}
        self._lock = threading.Lock()

    def consume_jti(self, jti: str, expires_at: datetime) -> bool:
        return self._replay.consume(jti, expires_at)

    def get_receipt(self, request_id: str) -> dict[str, object] | None:
        with self._lock:
            item = self._receipts.get(request_id)
            return dict(item) if item is not None else None

    def save_receipt(self, request_id: str, receipt: dict[str, object]) -> None:
        with self._lock:
            self._receipts[request_id] = dict(receipt)


class AsyncInMemoryDataDeletionStore:
    def __init__(self) -> None:
        self._replay = AsyncInMemoryReplayGuard()
        self._receipts: dict[str, dict[str, object]] = {}
        self._lock: asyncio.Lock | None = None

    def _guard(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def consume_jti(self, jti: str, expires_at: datetime) -> bool:
        return await self._replay.consume(jti, expires_at)

    async def get_receipt(self, request_id: str) -> dict[str, object] | None:
        async with self._guard():
            item = self._receipts.get(request_id)
            return dict(item) if item is not None else None

    async def save_receipt(self, request_id: str, receipt: dict[str, object]) -> None:
        async with self._guard():
            self._receipts[request_id] = dict(receipt)


class InMemoryLock:
    def __init__(self) -> None:
        self._locks: dict[str, tuple[str, datetime]] = {}
        self._guard = threading.Lock()

    def acquire(self, key: str, owner: str, ttl_seconds: float) -> bool:
        with self._guard:
            now = utcnow()
            existing = self._locks.get(key)
            if existing is not None and existing[1] > now and existing[0] != owner:
                return False
            self._locks[key] = (owner, now + timedelta(seconds=ttl_seconds))
            return True

    def release(self, key: str, owner: str) -> bool:
        with self._guard:
            existing = self._locks.get(key)
            if existing is not None and existing[0] == owner:
                self._locks.pop(key, None)
                return True
            return False


class AsyncInMemoryLock:
    def __init__(self) -> None:
        self._sync = InMemoryLock()
        self._guard: asyncio.Lock | None = None

    def _lock(self) -> asyncio.Lock:
        if self._guard is None:
            self._guard = asyncio.Lock()
        return self._guard

    async def acquire(self, key: str, owner: str, ttl_seconds: float) -> bool:
        async with self._lock():
            return self._sync.acquire(key, owner, ttl_seconds)

    async def release(self, key: str, owner: str) -> bool:
        async with self._lock():
            return self._sync.release(key, owner)
