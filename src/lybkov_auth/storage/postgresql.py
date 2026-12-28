"""PostgreSQL storage adapters (Sync and Async) via psycopg 3."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable, Iterator, Sequence
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta
from typing import Any

from .._optional import require_optional
from ..config import SecretValue
from ..exceptions import ConfigurationError, StateConflictError, StateError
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

SCHEMA_VERSION = 1

POSTGRESQL_DDL = """
CREATE TABLE IF NOT EXISTS lybkov_auth_schema (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS lybkov_auth_credentials (
    namespace TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    payload TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS lybkov_auth_sessions (
    namespace TEXT NOT NULL,
    session_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    sid TEXT NOT NULL,
    version INTEGER NOT NULL,
    refresh_digest TEXT,
    expires_at TIMESTAMPTZ NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (namespace, session_id)
);
CREATE INDEX IF NOT EXISTS ix_lybkov_pg_sess_exp ON lybkov_auth_sessions (expires_at);
CREATE INDEX IF NOT EXISTS ix_lybkov_pg_sess_sub ON lybkov_auth_sessions (namespace, subject);
CREATE INDEX IF NOT EXISTS ix_lybkov_pg_sess_sid ON lybkov_auth_sessions (namespace, sid);
CREATE TABLE IF NOT EXISTS lybkov_auth_rotations (
    namespace TEXT NOT NULL,
    session_id TEXT NOT NULL,
    owner TEXT NOT NULL,
    old_refresh_digest TEXT NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    lease_expires_at TIMESTAMPTZ NOT NULL,
    completed BOOLEAN NOT NULL DEFAULT FALSE,
    completed_version INTEGER,
    operation_id TEXT,
    source_generation INTEGER NOT NULL DEFAULT 1,
    protocol_version TEXT NOT NULL DEFAULT '1.0',
    binding_key_id TEXT,
    operation_status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (namespace, session_id)
);
ALTER TABLE lybkov_auth_rotations ADD COLUMN IF NOT EXISTS operation_id TEXT;
ALTER TABLE lybkov_auth_rotations ADD COLUMN IF NOT EXISTS source_generation INTEGER NOT NULL DEFAULT 1;
ALTER TABLE lybkov_auth_rotations ADD COLUMN IF NOT EXISTS protocol_version TEXT NOT NULL DEFAULT '1.0';
ALTER TABLE lybkov_auth_rotations ADD COLUMN IF NOT EXISTS binding_key_id TEXT;
ALTER TABLE lybkov_auth_rotations ADD COLUMN IF NOT EXISTS operation_status TEXT NOT NULL DEFAULT 'pending';
ALTER TABLE lybkov_auth_rotations ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS lybkov_auth_pending (
    namespace TEXT NOT NULL,
    state TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (namespace, state)
);
CREATE TABLE IF NOT EXISTS lybkov_auth_backchannel (
    namespace TEXT NOT NULL,
    jti TEXT NOT NULL,
    status TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (namespace, jti)
);
CREATE TABLE IF NOT EXISTS lybkov_auth_deletion_jti (
    namespace TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (namespace, jti)
);
CREATE TABLE IF NOT EXISTS lybkov_auth_deletion_receipts (
    namespace TEXT NOT NULL,
    request_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (namespace, request_id)
);
CREATE TABLE IF NOT EXISTS lybkov_auth_locks (
    namespace TEXT NOT NULL,
    lock_key TEXT NOT NULL,
    owner TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (namespace, lock_key)
);
"""


class PostgreSQLStorage:
    """Synchronous PostgreSQL storage adapter. Never closes an externally supplied pool."""

    supports_durable_refresh_recovery = True

    def __init__(
        self,
        dsn: str | None = None,
        *,
        pool: Any = None,
        namespace: str = "default",
        encryption_key: SecretValue | bytes | None = None,
        previous_keys: Sequence[SecretValue | bytes] = (),
        keyring: StorageKeyRing | None = None,
    ) -> None:
        require_optional("psycopg", "postgresql")
        pool_mod = require_optional("psycopg_pool", "postgresql")
        self.namespace = namespace
        self._cipher = StorageCipher(
            encryption_key, keyring=keyring, previous_keys=previous_keys, require_key=True
        )
        if pool is not None:
            self._pool = pool
            self._owns_pool = False
        elif dsn:
            self._pool = pool_mod.ConnectionPool(dsn, open=True)
            self._owns_pool = True
        else:
            raise ConfigurationError("PostgreSQLStorage requires dsn or external pool")

    def close(self) -> None:
        if self._owns_pool:
            self._pool.close()

    @contextmanager
    def _tx(self) -> Iterator[Any]:
        with self._pool.connection() as conn:
            with conn.transaction():
                yield conn

    def migrate(self) -> None:
        with self._tx() as conn:
            for stmt in (s.strip() for s in POSTGRESQL_DDL.split(";") if s.strip()):
                conn.execute(stmt)
            conn.execute(
                "INSERT INTO lybkov_auth_schema (id, version) VALUES (1, %s) ON CONFLICT (id) DO NOTHING",
                (SCHEMA_VERSION,),
            )

    def purge_expired(self) -> int:
        now = utcnow()
        with self._tx() as conn:
            total = 0
            for table in (
                "lybkov_auth_sessions",
                "lybkov_auth_pending",
                "lybkov_auth_backchannel",
                "lybkov_auth_deletion_jti",
                "lybkov_auth_locks",
            ):
                cur = conn.execute(
                    f"DELETE FROM {table} WHERE namespace = %s AND expires_at <= %s",  # noqa: S608
                    (self.namespace, now),
                )
                total += int(cur.rowcount or 0)
            return total

    # --- CredentialsStore ---
    def load(self) -> RegistrationState | None:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT payload FROM lybkov_auth_credentials WHERE namespace = %s",
                (self.namespace,),
            ).fetchone()
            if row is None:
                return None
            raw = self._cipher.decrypt_text(str(row[0]), aad=f"cred:{self.namespace}")
            return RegistrationState.from_storage_dict(json.loads(raw))

    def save(self, state: RegistrationState, *, expected_version: int | None = None) -> None:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT version FROM lybkov_auth_credentials WHERE namespace = %s FOR UPDATE",
                (self.namespace,),
            ).fetchone()
            prev_ver = int(row[0]) if row is not None else 0
            if expected_version is not None and prev_ver != expected_version:
                raise StateConflictError("credentials state version conflict")
            state.version = prev_ver + 1
            encoded = self._cipher.encrypt_text(
                json.dumps(state.to_storage_dict(), sort_keys=True),
                aad=f"cred:{self.namespace}",
            )
            conn.execute(
                """
                INSERT INTO lybkov_auth_credentials (namespace, version, payload, updated_at)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (namespace) DO UPDATE SET
                    version = EXCLUDED.version,
                    payload = EXCLUDED.payload,
                    updated_at = EXCLUDED.updated_at
                """,
                (self.namespace, state.version, encoded, utcnow()),
            )

    def update(
        self, updater: Callable[[RegistrationState | None], RegistrationState]
    ) -> RegistrationState:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT version, payload FROM lybkov_auth_credentials WHERE namespace = %s FOR UPDATE",
                (self.namespace,),
            ).fetchone()
            current: RegistrationState | None = None
            prev_ver = 0
            if row is not None:
                prev_ver = int(row[0])
                raw = self._cipher.decrypt_text(str(row[1]), aad=f"cred:{self.namespace}")
                current = RegistrationState.from_storage_dict(json.loads(raw))
            updated = updater(current)
            updated.version = prev_ver + 1
            encoded = self._cipher.encrypt_text(
                json.dumps(updated.to_storage_dict(), sort_keys=True),
                aad=f"cred:{self.namespace}",
            )
            conn.execute(
                """
                INSERT INTO lybkov_auth_credentials (namespace, version, payload, updated_at)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (namespace) DO UPDATE SET
                    version = EXCLUDED.version,
                    payload = EXCLUDED.payload,
                    updated_at = EXCLUDED.updated_at
                """,
                (self.namespace, updated.version, encoded, utcnow()),
            )
            return updated

    # --- SessionStore ---
    def _encode_session(self, session: LocalSession) -> str:
        return self._cipher.encrypt_text(
            json.dumps(session.to_dict(), separators=(",", ":")),
            aad=f"sess:{self.namespace}:{session.id}",
        )

    def _decode_session(self, session_id: str, payload: str) -> LocalSession:
        raw = self._cipher.decrypt_text(payload, aad=f"sess:{self.namespace}:{session_id}")
        return LocalSession.from_dict(json.loads(raw))

    def list_session_ids(self) -> list[str]:
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT session_id FROM lybkov_auth_sessions WHERE namespace = %s AND expires_at > %s",
                (self.namespace, utcnow()),
            ).fetchall()
            return [str(r[0]) for r in rows]

    def create(self, session: LocalSession) -> None:
        now = utcnow()
        if session.expires_at <= now:
            raise StateError("cannot create expired session")
        digest = (
            refresh_token_digest(session.tokens.refresh_token)
            if session.tokens.refresh_token
            else None
        )
        psycopg = require_optional("psycopg", "postgresql")
        with self._tx() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO lybkov_auth_sessions
                        (namespace, session_id, subject, sid, version, refresh_digest, expires_at, payload)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        self.namespace,
                        session.id,
                        session.user.subject,
                        session.user.session_id or "",
                        session.version,
                        digest,
                        session.expires_at,
                        self._encode_session(session),
                    ),
                )
            except psycopg.errors.UniqueViolation:
                raise StateError("session id collision") from None

    def get(self, session_id: str) -> LocalSession | None:
        now = utcnow()
        with self._tx() as conn:
            row = conn.execute(
                "SELECT payload, expires_at FROM lybkov_auth_sessions WHERE namespace = %s AND session_id = %s",
                (self.namespace, session_id),
            ).fetchone()
            if row is None or row[1] <= now:
                return None
            sess = self._decode_session(session_id, str(row[0]))
            return None if sess.is_expired() else sess

    def replace(self, session: LocalSession, *, expected_version: int) -> bool:
        digest = (
            refresh_token_digest(session.tokens.refresh_token)
            if session.tokens.refresh_token
            else None
        )
        with self._tx() as conn:
            cur = conn.execute(
                """
                UPDATE lybkov_auth_sessions
                SET version = %s, refresh_digest = %s, expires_at = %s, payload = %s
                WHERE namespace = %s AND session_id = %s AND version = %s
                """,
                (
                    session.version,
                    digest,
                    session.expires_at,
                    self._encode_session(session),
                    self.namespace,
                    session.id,
                    expected_version,
                ),
            )
            return int(cur.rowcount or 0) == 1

    def delete(self, session_id: str) -> None:
        with self._tx() as conn:
            conn.execute(
                "DELETE FROM lybkov_auth_sessions WHERE namespace = %s AND session_id = %s",
                (self.namespace, session_id),
            )
            conn.execute(
                "DELETE FROM lybkov_auth_rotations WHERE namespace = %s AND session_id = %s",
                (self.namespace, session_id),
            )

    def revoke_matching(self, subject: str | None, sid: str | None) -> int:
        if not subject and not sid:
            return 0
        with self._tx() as conn:
            if subject and sid:
                cur = conn.execute(
                    "DELETE FROM lybkov_auth_sessions WHERE namespace = %s AND subject = %s AND sid = %s",
                    (self.namespace, subject, sid),
                )
            elif subject:
                cur = conn.execute(
                    "DELETE FROM lybkov_auth_sessions WHERE namespace = %s AND subject = %s",
                    (self.namespace, subject),
                )
            else:
                cur = conn.execute(
                    "DELETE FROM lybkov_auth_sessions WHERE namespace = %s AND sid = %s",
                    (self.namespace, sid),
                )
            return int(cur.rowcount or 0)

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
        now = utcnow()
        with self._tx() as conn:
            row = conn.execute(
                """
                SELECT payload, refresh_digest, expires_at
                FROM lybkov_auth_sessions
                WHERE namespace = %s AND session_id = %s
                FOR UPDATE
                """,
                (self.namespace, session_id),
            ).fetchone()
            if row is None or row[2] <= now:
                return RotationClaim(status="missing")
            sess = self._decode_session(session_id, str(row[0]))
            if row[1] != old_refresh_digest:
                return RotationClaim(status="completed", session=sess)
            rot = conn.execute(
                """
                SELECT owner, old_refresh_digest, started_at, lease_expires_at, completed,
                       completed_version, operation_id, source_generation, protocol_version,
                       binding_key_id, operation_status, attempts
                FROM lybkov_auth_rotations
                WHERE namespace = %s AND session_id = %s
                FOR UPDATE
                """,
                (self.namespace, session_id),
            ).fetchone()
            existing_rec: RotationRecord | None = None
            if rot is not None:
                existing_rec = RotationRecord(
                    owner=str(rot[0]),
                    old_refresh_digest=str(rot[1]),
                    started_at=rot[2],
                    lease_expires_at=rot[3],
                    completed=bool(rot[4]),
                    completed_version=int(rot[5]) if rot[5] is not None else None,
                    operation_id=str(rot[6]) if rot[6] is not None else None,
                    source_generation=int(rot[7] or 1),
                    protocol_version=str(rot[8] or "1.0"),
                    binding_key_id=str(rot[9]) if rot[9] is not None else None,
                    operation_status=str(rot[10] or "pending"),
                    attempts=int(rot[11] or 0),
                )
                if existing_rec.completed and existing_rec.old_refresh_digest == old_refresh_digest:
                    return RotationClaim(status="completed", session=sess, record=existing_rec)
                if not existing_rec.completed and rot[3] > now:
                    return RotationClaim(status="in_progress", session=sess, record=existing_rec)
            lease_exp = now + timedelta(seconds=lease_ttl_seconds)
            rec = resolve_rotation_operation(
                existing_rec,
                owner=owner,
                old_refresh_digest=old_refresh_digest,
                started_at=now,
                lease_expires_at=lease_exp,
                operation_id=operation_id,
                source_generation=source_generation,
                protocol_version=protocol_version,
                binding_key_id=binding_key_id,
            )
            conn.execute(
                """
                INSERT INTO lybkov_auth_rotations
                    (namespace, session_id, owner, old_refresh_digest, started_at, lease_expires_at,
                     completed, completed_version, operation_id, source_generation, protocol_version,
                     binding_key_id, operation_status, attempts)
                VALUES (%s, %s, %s, %s, %s, %s, FALSE, NULL, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (namespace, session_id) DO UPDATE SET
                    owner = EXCLUDED.owner,
                    old_refresh_digest = EXCLUDED.old_refresh_digest,
                    started_at = EXCLUDED.started_at,
                    lease_expires_at = EXCLUDED.lease_expires_at,
                    completed = FALSE,
                    completed_version = NULL,
                    operation_id = EXCLUDED.operation_id,
                    source_generation = EXCLUDED.source_generation,
                    protocol_version = EXCLUDED.protocol_version,
                    binding_key_id = EXCLUDED.binding_key_id,
                    operation_status = EXCLUDED.operation_status,
                    attempts = EXCLUDED.attempts
                """,
                (
                    self.namespace,
                    session_id,
                    rec.owner,
                    rec.old_refresh_digest,
                    now,
                    lease_exp,
                    rec.operation_id,
                    rec.source_generation,
                    rec.protocol_version,
                    rec.binding_key_id,
                    rec.operation_status,
                    rec.attempts,
                ),
            )
            return RotationClaim(status="acquired", session=sess, record=rec)

    def complete_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        updated: LocalSession,
    ) -> bool:
        now = utcnow()
        new_digest = (
            refresh_token_digest(updated.tokens.refresh_token)
            if updated.tokens.refresh_token
            else None
        )
        with self._tx() as conn:
            srow = conn.execute(
                """
                SELECT refresh_digest
                FROM lybkov_auth_sessions
                WHERE namespace = %s AND session_id = %s
                FOR UPDATE
                """,
                (self.namespace, session_id),
            ).fetchone()
            if srow is None or srow[0] != old_refresh_digest:
                return False
            rot = conn.execute(
                """
                SELECT owner, old_refresh_digest, lease_expires_at, completed
                FROM lybkov_auth_rotations
                WHERE namespace = %s AND session_id = %s
                FOR UPDATE
                """,
                (self.namespace, session_id),
            ).fetchone()
            if (
                rot is None
                or bool(rot[3])
                or rot[0] != owner
                or rot[1] != old_refresh_digest
                or rot[2] <= now
            ):
                return False
            cur = conn.execute(
                """
                UPDATE lybkov_auth_sessions
                SET version = %s, refresh_digest = %s, expires_at = %s, payload = %s
                WHERE namespace = %s AND session_id = %s AND refresh_digest = %s
                """,
                (
                    updated.version,
                    new_digest,
                    updated.expires_at,
                    self._encode_session(updated),
                    self.namespace,
                    session_id,
                    old_refresh_digest,
                ),
            )
            if int(cur.rowcount or 0) != 1:
                return False
            conn.execute(
                "UPDATE lybkov_auth_rotations SET completed = TRUE, completed_version = %s WHERE namespace = %s AND session_id = %s",
                (updated.version, self.namespace, session_id),
            )
            return True

    def abandon_rotation(self, session_id: str, *, owner: str) -> None:
        with self._tx() as conn:
            conn.execute(
                "DELETE FROM lybkov_auth_rotations WHERE namespace = %s AND session_id = %s AND owner = %s AND completed = FALSE",
                (self.namespace, session_id, owner),
            )

    # --- PendingAuthorizationStore ---
    def put(self, request: AuthorizationRequest) -> None:
        psycopg = require_optional("psycopg", "postgresql")
        with self._tx() as conn:
            try:
                conn.execute(
                    "INSERT INTO lybkov_auth_pending (namespace, state, expires_at, payload) VALUES (%s, %s, %s, %s)",
                    (
                        self.namespace,
                        request.state,
                        request.expires_at,
                        self._cipher.encrypt_text(
                            json.dumps(request.to_dict()),
                            aad=f"pending:{self.namespace}:{request.state}",
                        ),
                    ),
                )
            except psycopg.errors.UniqueViolation:
                raise StateError("authorization state collision") from None

    def consume(self, state: str) -> AuthorizationRequest | None:
        now = utcnow()
        with self._tx() as conn:
            row = conn.execute(
                "DELETE FROM lybkov_auth_pending WHERE namespace = %s AND state = %s RETURNING payload, expires_at",
                (self.namespace, state),
            ).fetchone()
            if row is None or row[1] <= now:
                return None
            raw = self._cipher.decrypt_text(str(row[0]), aad=f"pending:{self.namespace}:{state}")
            request = AuthorizationRequest.from_dict(json.loads(raw))
            return None if request.is_expired() else request

    # --- BackChannelOperationStore ---
    def begin(self, jti: str, expires_at: datetime) -> str:
        now = utcnow()
        with self._tx() as conn:
            row = conn.execute(
                "SELECT status, expires_at FROM lybkov_auth_backchannel WHERE namespace = %s AND jti = %s FOR UPDATE",
                (self.namespace, jti),
            ).fetchone()
            if row is not None and row[1] > now:
                return str(row[0])
            conn.execute(
                """
                INSERT INTO lybkov_auth_backchannel (namespace, jti, status, expires_at)
                VALUES (%s, %s, 'in_progress', %s)
                ON CONFLICT (namespace, jti) DO UPDATE SET status = 'in_progress', expires_at = EXCLUDED.expires_at
                """,
                (self.namespace, jti, expires_at),
            )
            return "started"

    def complete(self, jti: str) -> None:
        with self._tx() as conn:
            conn.execute(
                "UPDATE lybkov_auth_backchannel SET status = 'completed' WHERE namespace = %s AND jti = %s",
                (self.namespace, jti),
            )

    def abandon(self, jti: str) -> None:
        with self._tx() as conn:
            conn.execute(
                "DELETE FROM lybkov_auth_backchannel WHERE namespace = %s AND jti = %s AND status = 'in_progress'",
                (self.namespace, jti),
            )

    # --- DataDeletionStore ---
    def consume_jti(self, jti: str, expires_at: datetime) -> bool:
        now = utcnow()
        with self._tx() as conn:
            conn.execute(
                "DELETE FROM lybkov_auth_deletion_jti WHERE namespace = %s AND expires_at <= %s",
                (self.namespace, now),
            )
            cur = conn.execute(
                "INSERT INTO lybkov_auth_deletion_jti (namespace, jti, expires_at) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
                (self.namespace, jti, expires_at),
            )
            return int(cur.rowcount or 0) == 1

    def get_receipt(self, request_id: str) -> dict[str, object] | None:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT payload FROM lybkov_auth_deletion_receipts WHERE namespace = %s AND request_id = %s",
                (self.namespace, request_id),
            ).fetchone()
            if row is None:
                return None
            data = json.loads(str(row[0]))
            return dict(data) if isinstance(data, dict) else None

    def save_receipt(self, request_id: str, receipt: dict[str, object]) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO lybkov_auth_deletion_receipts (namespace, request_id, payload, created_at)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (namespace, request_id) DO UPDATE SET payload = EXCLUDED.payload
                """,
                (self.namespace, request_id, json.dumps(receipt), utcnow()),
            )

    # --- DistributedLock ---
    def acquire(self, key: str, owner: str, ttl_seconds: float) -> bool:
        now = utcnow()
        exp = now + timedelta(seconds=ttl_seconds)
        with self._tx() as conn:
            row = conn.execute(
                "SELECT owner, expires_at FROM lybkov_auth_locks WHERE namespace = %s AND lock_key = %s FOR UPDATE",
                (self.namespace, key),
            ).fetchone()
            if row is not None and row[1] > now and row[0] != owner:
                return False
            conn.execute(
                """
                INSERT INTO lybkov_auth_locks (namespace, lock_key, owner, expires_at)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (namespace, lock_key) DO UPDATE SET owner = EXCLUDED.owner, expires_at = EXCLUDED.expires_at
                """,
                (self.namespace, key, owner, exp),
            )
            return True

    def release(self, key: str, owner: str) -> bool:
        with self._tx() as conn:
            cur = conn.execute(
                "DELETE FROM lybkov_auth_locks WHERE namespace = %s AND lock_key = %s AND owner = %s",
                (self.namespace, key, owner),
            )
            return int(cur.rowcount or 0) == 1


class AsyncPostgreSQLStorage:
    """Asynchronous PostgreSQL storage adapter via psycopg 3 AsyncConnectionPool."""

    supports_durable_refresh_recovery = True

    def __init__(
        self,
        dsn: str | None = None,
        *,
        pool: Any = None,
        namespace: str = "default",
        encryption_key: SecretValue | bytes | None = None,
        previous_keys: Sequence[SecretValue | bytes] = (),
        keyring: StorageKeyRing | None = None,
    ) -> None:
        require_optional("psycopg", "postgresql")
        pool_mod = require_optional("psycopg_pool", "postgresql")
        self.namespace = namespace
        self._cipher = StorageCipher(
            encryption_key, keyring=keyring, previous_keys=previous_keys, require_key=True
        )
        if pool is not None:
            self._pool = pool
            self._owns_pool = False
        elif dsn:
            self._pool = pool_mod.AsyncConnectionPool(dsn, open=False)
            self._owns_pool = True
        else:
            raise ConfigurationError("AsyncPostgreSQLStorage requires dsn or external pool")
        self._opened = pool is not None

    async def open(self) -> None:
        if self._owns_pool and not self._opened:
            await self._pool.open()
            self._opened = True

    async def aclose(self) -> None:
        if self._owns_pool and self._opened:
            await self._pool.close()
            self._opened = False

    @asynccontextmanager
    async def _tx(self) -> AsyncIterator[Any]:
        await self.open()
        async with self._pool.connection() as conn:
            async with conn.transaction():
                yield conn

    async def migrate(self) -> None:
        async with self._tx() as conn:
            for stmt in (s.strip() for s in POSTGRESQL_DDL.split(";") if s.strip()):
                await conn.execute(stmt)
            await conn.execute(
                "INSERT INTO lybkov_auth_schema (id, version) VALUES (1, %s) ON CONFLICT (id) DO NOTHING",
                (SCHEMA_VERSION,),
            )

    async def purge_expired(self) -> int:
        now = utcnow()
        async with self._tx() as conn:
            total = 0
            for table in (
                "lybkov_auth_sessions",
                "lybkov_auth_pending",
                "lybkov_auth_backchannel",
                "lybkov_auth_deletion_jti",
                "lybkov_auth_locks",
            ):
                cur = await conn.execute(
                    f"DELETE FROM {table} WHERE namespace = %s AND expires_at <= %s",  # noqa: S608
                    (self.namespace, now),
                )
                total += int(cur.rowcount or 0)
            return total

    def _encode_session(self, session: LocalSession) -> str:
        return self._cipher.encrypt_text(
            json.dumps(session.to_dict(), separators=(",", ":")),
            aad=f"sess:{self.namespace}:{session.id}",
        )

    def _decode_session(self, session_id: str, payload: str) -> LocalSession:
        raw = self._cipher.decrypt_text(payload, aad=f"sess:{self.namespace}:{session_id}")
        return LocalSession.from_dict(json.loads(raw))

    async def create(self, session: LocalSession) -> None:
        now = utcnow()
        if session.expires_at <= now:
            raise StateError("cannot create expired session")
        digest = (
            refresh_token_digest(session.tokens.refresh_token)
            if session.tokens.refresh_token
            else None
        )
        psycopg = require_optional("psycopg", "postgresql")
        async with self._tx() as conn:
            try:
                await conn.execute(
                    """
                    INSERT INTO lybkov_auth_sessions
                        (namespace, session_id, subject, sid, version, refresh_digest, expires_at, payload)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        self.namespace,
                        session.id,
                        session.user.subject,
                        session.user.session_id or "",
                        session.version,
                        digest,
                        session.expires_at,
                        self._encode_session(session),
                    ),
                )
            except psycopg.errors.UniqueViolation:
                raise StateError("session id collision") from None

    async def get(self, session_id: str) -> LocalSession | None:
        now = utcnow()
        async with self._tx() as conn:
            cur = await conn.execute(
                "SELECT payload, expires_at FROM lybkov_auth_sessions WHERE namespace = %s AND session_id = %s",
                (self.namespace, session_id),
            )
            row = await cur.fetchone()
            if row is None or row[1] <= now:
                return None
            sess = self._decode_session(session_id, str(row[0]))
            return None if sess.is_expired() else sess

    async def replace(self, session: LocalSession, *, expected_version: int) -> bool:
        digest = (
            refresh_token_digest(session.tokens.refresh_token)
            if session.tokens.refresh_token
            else None
        )
        async with self._tx() as conn:
            cur = await conn.execute(
                """
                UPDATE lybkov_auth_sessions
                SET version = %s, refresh_digest = %s, expires_at = %s, payload = %s
                WHERE namespace = %s AND session_id = %s AND version = %s
                """,
                (
                    session.version,
                    digest,
                    session.expires_at,
                    self._encode_session(session),
                    self.namespace,
                    session.id,
                    expected_version,
                ),
            )
            return int(cur.rowcount or 0) == 1

    async def delete(self, session_id: str) -> None:
        async with self._tx() as conn:
            await conn.execute(
                "DELETE FROM lybkov_auth_sessions WHERE namespace = %s AND session_id = %s",
                (self.namespace, session_id),
            )
            await conn.execute(
                "DELETE FROM lybkov_auth_rotations WHERE namespace = %s AND session_id = %s",
                (self.namespace, session_id),
            )

    async def revoke_matching(self, subject: str | None, sid: str | None) -> int:
        if not subject and not sid:
            return 0
        async with self._tx() as conn:
            if subject and sid:
                cur = await conn.execute(
                    "DELETE FROM lybkov_auth_sessions WHERE namespace = %s AND subject = %s AND sid = %s",
                    (self.namespace, subject, sid),
                )
            elif subject:
                cur = await conn.execute(
                    "DELETE FROM lybkov_auth_sessions WHERE namespace = %s AND subject = %s",
                    (self.namespace, subject),
                )
            else:
                cur = await conn.execute(
                    "DELETE FROM lybkov_auth_sessions WHERE namespace = %s AND sid = %s",
                    (self.namespace, sid),
                )
            return int(cur.rowcount or 0)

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
        now = utcnow()
        async with self._tx() as conn:
            cur = await conn.execute(
                """
                SELECT payload, refresh_digest, expires_at
                FROM lybkov_auth_sessions
                WHERE namespace = %s AND session_id = %s
                FOR UPDATE
                """,
                (self.namespace, session_id),
            )
            row = await cur.fetchone()
            if row is None or row[2] <= now:
                return RotationClaim(status="missing")
            sess = self._decode_session(session_id, str(row[0]))
            if row[1] != old_refresh_digest:
                return RotationClaim(status="completed", session=sess)
            rcur = await conn.execute(
                """
                SELECT owner, old_refresh_digest, started_at, lease_expires_at, completed,
                       completed_version, operation_id, source_generation, protocol_version,
                       binding_key_id, operation_status, attempts
                FROM lybkov_auth_rotations
                WHERE namespace = %s AND session_id = %s
                FOR UPDATE
                """,
                (self.namespace, session_id),
            )
            rot = await rcur.fetchone()
            existing_rec: RotationRecord | None = None
            if rot is not None:
                existing_rec = RotationRecord(
                    owner=str(rot[0]),
                    old_refresh_digest=str(rot[1]),
                    started_at=rot[2],
                    lease_expires_at=rot[3],
                    completed=bool(rot[4]),
                    completed_version=int(rot[5]) if rot[5] is not None else None,
                    operation_id=str(rot[6]) if rot[6] is not None else None,
                    source_generation=int(rot[7] or 1),
                    protocol_version=str(rot[8] or "1.0"),
                    binding_key_id=str(rot[9]) if rot[9] is not None else None,
                    operation_status=str(rot[10] or "pending"),
                    attempts=int(rot[11] or 0),
                )
                if existing_rec.completed and existing_rec.old_refresh_digest == old_refresh_digest:
                    return RotationClaim(status="completed", session=sess, record=existing_rec)
                if not existing_rec.completed and rot[3] > now:
                    return RotationClaim(status="in_progress", session=sess, record=existing_rec)
            lease_exp = now + timedelta(seconds=lease_ttl_seconds)
            rec = resolve_rotation_operation(
                existing_rec,
                owner=owner,
                old_refresh_digest=old_refresh_digest,
                started_at=now,
                lease_expires_at=lease_exp,
                operation_id=operation_id,
                source_generation=source_generation,
                protocol_version=protocol_version,
                binding_key_id=binding_key_id,
            )
            await conn.execute(
                """
                INSERT INTO lybkov_auth_rotations
                    (namespace, session_id, owner, old_refresh_digest, started_at, lease_expires_at,
                     completed, completed_version, operation_id, source_generation, protocol_version,
                     binding_key_id, operation_status, attempts)
                VALUES (%s, %s, %s, %s, %s, %s, FALSE, NULL, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (namespace, session_id) DO UPDATE SET
                    owner = EXCLUDED.owner,
                    old_refresh_digest = EXCLUDED.old_refresh_digest,
                    started_at = EXCLUDED.started_at,
                    lease_expires_at = EXCLUDED.lease_expires_at,
                    completed = FALSE,
                    completed_version = NULL,
                    operation_id = EXCLUDED.operation_id,
                    source_generation = EXCLUDED.source_generation,
                    protocol_version = EXCLUDED.protocol_version,
                    binding_key_id = EXCLUDED.binding_key_id,
                    operation_status = EXCLUDED.operation_status,
                    attempts = EXCLUDED.attempts
                """,
                (
                    self.namespace,
                    session_id,
                    rec.owner,
                    rec.old_refresh_digest,
                    now,
                    lease_exp,
                    rec.operation_id,
                    rec.source_generation,
                    rec.protocol_version,
                    rec.binding_key_id,
                    rec.operation_status,
                    rec.attempts,
                ),
            )
            return RotationClaim(status="acquired", session=sess, record=rec)

    async def complete_rotation(
        self,
        session_id: str,
        *,
        owner: str,
        old_refresh_digest: str,
        updated: LocalSession,
    ) -> bool:
        now = utcnow()
        new_digest = (
            refresh_token_digest(updated.tokens.refresh_token)
            if updated.tokens.refresh_token
            else None
        )
        async with self._tx() as conn:
            scur = await conn.execute(
                """
                SELECT refresh_digest
                FROM lybkov_auth_sessions
                WHERE namespace = %s AND session_id = %s
                FOR UPDATE
                """,
                (self.namespace, session_id),
            )
            srow = await scur.fetchone()
            if srow is None or srow[0] != old_refresh_digest:
                return False
            rcur = await conn.execute(
                """
                SELECT owner, old_refresh_digest, lease_expires_at, completed
                FROM lybkov_auth_rotations
                WHERE namespace = %s AND session_id = %s
                FOR UPDATE
                """,
                (self.namespace, session_id),
            )
            rot = await rcur.fetchone()
            if (
                rot is None
                or bool(rot[3])
                or rot[0] != owner
                or rot[1] != old_refresh_digest
                or rot[2] <= now
            ):
                return False
            cur = await conn.execute(
                """
                UPDATE lybkov_auth_sessions
                SET version = %s, refresh_digest = %s, expires_at = %s, payload = %s
                WHERE namespace = %s AND session_id = %s AND refresh_digest = %s
                """,
                (
                    updated.version,
                    new_digest,
                    updated.expires_at,
                    self._encode_session(updated),
                    self.namespace,
                    session_id,
                    old_refresh_digest,
                ),
            )
            if int(cur.rowcount or 0) != 1:
                return False
            await conn.execute(
                "UPDATE lybkov_auth_rotations SET completed = TRUE, completed_version = %s WHERE namespace = %s AND session_id = %s",
                (updated.version, self.namespace, session_id),
            )
            return True

    async def abandon_rotation(self, session_id: str, *, owner: str) -> None:
        async with self._tx() as conn:
            await conn.execute(
                "DELETE FROM lybkov_auth_rotations WHERE namespace = %s AND session_id = %s AND owner = %s AND completed = FALSE",
                (self.namespace, session_id, owner),
            )

    async def put(self, request: AuthorizationRequest) -> None:
        psycopg = require_optional("psycopg", "postgresql")
        async with self._tx() as conn:
            try:
                await conn.execute(
                    "INSERT INTO lybkov_auth_pending (namespace, state, expires_at, payload) VALUES (%s, %s, %s, %s)",
                    (
                        self.namespace,
                        request.state,
                        request.expires_at,
                        self._cipher.encrypt_text(
                            json.dumps(request.to_dict()),
                            aad=f"pending:{self.namespace}:{request.state}",
                        ),
                    ),
                )
            except psycopg.errors.UniqueViolation:
                raise StateError("authorization state collision") from None

    async def consume(self, state: str) -> AuthorizationRequest | None:
        now = utcnow()
        async with self._tx() as conn:
            cur = await conn.execute(
                "DELETE FROM lybkov_auth_pending WHERE namespace = %s AND state = %s RETURNING payload, expires_at",
                (self.namespace, state),
            )
            row = await cur.fetchone()
            if row is None or row[1] <= now:
                return None
            raw = self._cipher.decrypt_text(str(row[0]), aad=f"pending:{self.namespace}:{state}")
            request = AuthorizationRequest.from_dict(json.loads(raw))
            return None if request.is_expired() else request

    async def begin(self, jti: str, expires_at: datetime) -> str:
        now = utcnow()
        async with self._tx() as conn:
            cur = await conn.execute(
                "SELECT status, expires_at FROM lybkov_auth_backchannel WHERE namespace = %s AND jti = %s FOR UPDATE",
                (self.namespace, jti),
            )
            row = await cur.fetchone()
            if row is not None and row[1] > now:
                return str(row[0])
            await conn.execute(
                """
                INSERT INTO lybkov_auth_backchannel (namespace, jti, status, expires_at)
                VALUES (%s, %s, 'in_progress', %s)
                ON CONFLICT (namespace, jti) DO UPDATE SET status = 'in_progress', expires_at = EXCLUDED.expires_at
                """,
                (self.namespace, jti, expires_at),
            )
            return "started"

    async def complete(self, jti: str) -> None:
        async with self._tx() as conn:
            await conn.execute(
                "UPDATE lybkov_auth_backchannel SET status = 'completed' WHERE namespace = %s AND jti = %s",
                (self.namespace, jti),
            )

    async def abandon(self, jti: str) -> None:
        async with self._tx() as conn:
            await conn.execute(
                "DELETE FROM lybkov_auth_backchannel WHERE namespace = %s AND jti = %s AND status = 'in_progress'",
                (self.namespace, jti),
            )

    async def consume_jti(self, jti: str, expires_at: datetime) -> bool:
        now = utcnow()
        async with self._tx() as conn:
            await conn.execute(
                "DELETE FROM lybkov_auth_deletion_jti WHERE namespace = %s AND expires_at <= %s",
                (self.namespace, now),
            )
            cur = await conn.execute(
                "INSERT INTO lybkov_auth_deletion_jti (namespace, jti, expires_at) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
                (self.namespace, jti, expires_at),
            )
            return int(cur.rowcount or 0) == 1

    async def get_receipt(self, request_id: str) -> dict[str, object] | None:
        async with self._tx() as conn:
            cur = await conn.execute(
                "SELECT payload FROM lybkov_auth_deletion_receipts WHERE namespace = %s AND request_id = %s",
                (self.namespace, request_id),
            )
            row = await cur.fetchone()
            if row is None:
                return None
            data = json.loads(str(row[0]))
            return dict(data) if isinstance(data, dict) else None

    async def save_receipt(self, request_id: str, receipt: dict[str, object]) -> None:
        async with self._tx() as conn:
            await conn.execute(
                """
                INSERT INTO lybkov_auth_deletion_receipts (namespace, request_id, payload, created_at)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (namespace, request_id) DO UPDATE SET payload = EXCLUDED.payload
                """,
                (self.namespace, request_id, json.dumps(receipt), utcnow()),
            )

    async def acquire(self, key: str, owner: str, ttl_seconds: float) -> bool:
        now = utcnow()
        exp = now + timedelta(seconds=ttl_seconds)
        async with self._tx() as conn:
            cur = await conn.execute(
                "SELECT owner, expires_at FROM lybkov_auth_locks WHERE namespace = %s AND lock_key = %s FOR UPDATE",
                (self.namespace, key),
            )
            row = await cur.fetchone()
            if row is not None and row[1] > now and row[0] != owner:
                return False
            await conn.execute(
                """
                INSERT INTO lybkov_auth_locks (namespace, lock_key, owner, expires_at)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (namespace, lock_key) DO UPDATE SET owner = EXCLUDED.owner, expires_at = EXCLUDED.expires_at
                """,
                (self.namespace, key, owner, exp),
            )
            return True

    async def release(self, key: str, owner: str) -> bool:
        async with self._tx() as conn:
            cur = await conn.execute(
                "DELETE FROM lybkov_auth_locks WHERE namespace = %s AND lock_key = %s AND owner = %s",
                (self.namespace, key, owner),
            )
            return int(cur.rowcount or 0) == 1
