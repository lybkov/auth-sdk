"""SQLAlchemy 2 storage adapters (Sync Session and AsyncSession) with Alembic metadata."""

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


def build_sqlalchemy_metadata() -> tuple[Any, dict[str, Any]]:
    """Build isolated SQLAlchemy MetaData for Alembic and SDK tables."""
    sa = require_optional("sqlalchemy", "sqlalchemy")
    metadata = sa.MetaData()

    credentials = sa.Table(
        "lybkov_auth_sa_credentials",
        metadata,
        sa.Column("namespace", sa.String(128), primary_key=True),
        sa.Column("version", sa.Integer, nullable=False),
        sa.Column("payload", sa.Text, nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    sessions = sa.Table(
        "lybkov_auth_sa_sessions",
        metadata,
        sa.Column("namespace", sa.String(128), primary_key=True),
        sa.Column("session_id", sa.String(128), primary_key=True),
        sa.Column("subject", sa.String(255), nullable=False, index=True),
        sa.Column("sid", sa.String(255), nullable=False, index=True),
        sa.Column("version", sa.Integer, nullable=False),
        sa.Column("refresh_digest", sa.String(128), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, index=True),
        sa.Column("payload", sa.Text, nullable=False),
    )
    rotations = sa.Table(
        "lybkov_auth_sa_rotations",
        metadata,
        sa.Column("namespace", sa.String(128), primary_key=True),
        sa.Column("session_id", sa.String(128), primary_key=True),
        sa.Column("owner", sa.String(128), nullable=False),
        sa.Column("old_refresh_digest", sa.String(128), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed", sa.Boolean, nullable=False, default=False),
        sa.Column("completed_version", sa.Integer, nullable=True),
        sa.Column("operation_id", sa.String(128), nullable=True),
        sa.Column("source_generation", sa.Integer, nullable=False, default=1),
        sa.Column("protocol_version", sa.String(32), nullable=False, default="1.0"),
        sa.Column("binding_key_id", sa.String(128), nullable=True),
        sa.Column("operation_status", sa.String(32), nullable=False, default="pending"),
        sa.Column("attempts", sa.Integer, nullable=False, default=0),
    )
    locks = sa.Table(
        "lybkov_auth_sa_locks",
        metadata,
        sa.Column("namespace", sa.String(128), primary_key=True),
        sa.Column("lock_key", sa.String(255), primary_key=True),
        sa.Column("owner", sa.String(128), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    deletion_jti = sa.Table(
        "lybkov_auth_sa_deletion_jti",
        metadata,
        sa.Column("namespace", sa.String(128), primary_key=True),
        sa.Column("jti", sa.String(255), primary_key=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    deletion_receipts = sa.Table(
        "lybkov_auth_sa_deletion_receipts",
        metadata,
        sa.Column("namespace", sa.String(128), primary_key=True),
        sa.Column("request_id", sa.String(255), primary_key=True),
        sa.Column("payload", sa.Text, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    pending_auth = sa.Table(
        "lybkov_auth_sa_pending_auth",
        metadata,
        sa.Column("namespace", sa.String(128), primary_key=True),
        sa.Column("state", sa.String(255), primary_key=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, index=True),
        sa.Column("payload", sa.Text, nullable=False),
    )
    backchannel = sa.Table(
        "lybkov_auth_sa_backchannel",
        metadata,
        sa.Column("namespace", sa.String(128), primary_key=True),
        sa.Column("jti", sa.String(255), primary_key=True),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, index=True),
    )
    tables = {
        "credentials": credentials,
        "sessions": sessions,
        "rotations": rotations,
        "locks": locks,
        "deletion_jti": deletion_jti,
        "deletion_receipts": deletion_receipts,
        "pending_auth": pending_auth,
        "backchannel": backchannel,
    }
    return metadata, tables


def _as_utc(dt: datetime) -> datetime:
    from datetime import UTC

    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt


class SQLAlchemyStorage:
    """Synchronous SQLAlchemy 2 storage adapter.

    When ``external_session`` is supplied, only ``flush()`` is called; the caller
    retains full ownership of ``commit()`` and ``rollback()``.
    """

    supports_durable_refresh_recovery = True

    def __init__(
        self,
        session_factory: Callable[[], Any] | None = None,
        *,
        external_session: Any = None,
        namespace: str = "default",
        encryption_key: SecretValue | bytes | None = None,
        previous_keys: Sequence[SecretValue | bytes] = (),
        keyring: StorageKeyRing | None = None,
    ) -> None:
        self._sa = require_optional("sqlalchemy", "sqlalchemy")
        if session_factory is None and external_session is None:
            raise ConfigurationError(
                "SQLAlchemyStorage requires session_factory or external_session"
            )
        self._factory = session_factory
        self._external_session = external_session
        self.namespace = namespace
        self._cipher = StorageCipher(
            encryption_key, keyring=keyring, previous_keys=previous_keys, require_key=True
        )
        self.metadata, self._tables = build_sqlalchemy_metadata()

    @contextmanager
    def _session(self) -> Iterator[Any]:
        if self._external_session is not None:
            yield self._external_session
            self._external_session.flush()
            return
        assert self._factory is not None
        sess = self._factory()
        try:
            yield sess
            sess.commit()
        except Exception:
            sess.rollback()
            raise
        finally:
            sess.close()

    def create_tables(self, engine: Any) -> None:
        self.metadata.create_all(engine)

    # --- CredentialsStore ---
    def load(self) -> RegistrationState | None:
        t = self._tables["credentials"]
        with self._session() as db:
            row = db.execute(
                self._sa.select(t.c.payload).where(t.c.namespace == self.namespace)
            ).first()
            if row is None:
                return None
            raw = self._cipher.decrypt_text(str(row[0]), aad=f"cred:{self.namespace}")
            return RegistrationState.from_storage_dict(json.loads(raw))

    def save(self, state: RegistrationState, *, expected_version: int | None = None) -> None:
        t = self._tables["credentials"]
        with self._session() as db:
            row = db.execute(
                self._sa.select(t.c.version)
                .where(t.c.namespace == self.namespace)
                .with_for_update()
            ).first()
            prev_ver = int(row[0]) if row is not None else 0
            if expected_version is not None and prev_ver != expected_version:
                raise StateConflictError("credentials state version conflict")
            state.version = prev_ver + 1
            encoded = self._cipher.encrypt_text(
                json.dumps(state.to_storage_dict(), sort_keys=True),
                aad=f"cred:{self.namespace}",
            )
            if row is None:
                db.execute(
                    t.insert().values(
                        namespace=self.namespace,
                        version=state.version,
                        payload=encoded,
                        updated_at=utcnow(),
                    )
                )
            else:
                res = db.execute(
                    t.update()
                    .where(t.c.namespace == self.namespace, t.c.version == prev_ver)
                    .values(version=state.version, payload=encoded, updated_at=utcnow())
                )
                if getattr(res, "rowcount", 1) != 1:
                    raise StateConflictError("credentials state concurrent update conflict")

    def update(
        self, updater: Callable[[RegistrationState | None], RegistrationState]
    ) -> RegistrationState:
        t = self._tables["credentials"]
        with self._session() as db:
            row = db.execute(
                self._sa.select(t.c.version, t.c.payload)
                .where(t.c.namespace == self.namespace)
                .with_for_update()
            ).first()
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
            if row is None:
                db.execute(
                    t.insert().values(
                        namespace=self.namespace,
                        version=updated.version,
                        payload=encoded,
                        updated_at=utcnow(),
                    )
                )
            else:
                res = db.execute(
                    t.update()
                    .where(t.c.namespace == self.namespace, t.c.version == prev_ver)
                    .values(version=updated.version, payload=encoded, updated_at=utcnow())
                )
                if getattr(res, "rowcount", 1) != 1:
                    raise StateConflictError("credentials state concurrent update conflict")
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
        t = self._tables["sessions"]
        now = utcnow()
        with self._session() as db:
            rows = db.execute(
                self._sa.select(t.c.session_id).where(
                    t.c.namespace == self.namespace, t.c.expires_at > now
                )
            ).all()
            return [str(r[0]) for r in rows]

    def create(self, session: LocalSession) -> None:
        t = self._tables["sessions"]
        if session.expires_at <= utcnow():
            raise StateError("cannot create expired session")
        digest = (
            refresh_token_digest(session.tokens.refresh_token)
            if session.tokens.refresh_token
            else None
        )
        with self._session() as db:
            existing = db.execute(
                self._sa.select(t.c.session_id).where(
                    t.c.namespace == self.namespace, t.c.session_id == session.id
                )
            ).first()
            if existing is not None:
                raise StateError("session id collision")
            db.execute(
                t.insert().values(
                    namespace=self.namespace,
                    session_id=session.id,
                    subject=session.user.subject,
                    sid=session.user.session_id or "",
                    version=session.version,
                    refresh_digest=digest,
                    expires_at=session.expires_at,
                    payload=self._encode_session(session),
                )
            )

    def get(self, session_id: str) -> LocalSession | None:
        t = self._tables["sessions"]
        now = utcnow()
        with self._session() as db:
            row = db.execute(
                self._sa.select(t.c.payload, t.c.expires_at).where(
                    t.c.namespace == self.namespace, t.c.session_id == session_id
                )
            ).first()
            if row is None or _as_utc(row[1]) <= now:
                return None
            sess = self._decode_session(session_id, str(row[0]))
            return None if sess.is_expired() else sess

    def replace(self, session: LocalSession, *, expected_version: int) -> bool:
        t = self._tables["sessions"]
        digest = (
            refresh_token_digest(session.tokens.refresh_token)
            if session.tokens.refresh_token
            else None
        )
        with self._session() as db:
            cur = db.execute(
                t.update()
                .where(
                    t.c.namespace == self.namespace,
                    t.c.session_id == session.id,
                    t.c.version == expected_version,
                )
                .values(
                    version=session.version,
                    refresh_digest=digest,
                    expires_at=session.expires_at,
                    payload=self._encode_session(session),
                )
            )
            return int(cur.rowcount or 0) == 1

    def delete(self, session_id: str) -> None:
        ts = self._tables["sessions"]
        tr = self._tables["rotations"]
        with self._session() as db:
            db.execute(
                ts.delete().where(ts.c.namespace == self.namespace, ts.c.session_id == session_id)
            )
            db.execute(
                tr.delete().where(tr.c.namespace == self.namespace, tr.c.session_id == session_id)
            )

    def revoke_matching(self, subject: str | None, sid: str | None) -> int:
        if not subject and not sid:
            return 0
        t = self._tables["sessions"]
        conds = [t.c.namespace == self.namespace]
        if subject:
            conds.append(t.c.subject == subject)
        if sid:
            conds.append(t.c.sid == sid)
        with self._session() as db:
            cur = db.execute(t.delete().where(*conds))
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
        ts = self._tables["sessions"]
        tr = self._tables["rotations"]
        now = utcnow()
        with self._session() as db:
            row = db.execute(
                self._sa.select(ts.c.payload, ts.c.refresh_digest, ts.c.expires_at)
                .where(ts.c.namespace == self.namespace, ts.c.session_id == session_id)
                .with_for_update()
            ).first()
            if row is None or _as_utc(row[2]) <= now:
                return RotationClaim(status="missing")
            sess = self._decode_session(session_id, str(row[0]))
            if row[1] != old_refresh_digest:
                return RotationClaim(status="completed", session=sess)
            rot = db.execute(
                self._sa.select(
                    tr.c.owner,
                    tr.c.old_refresh_digest,
                    tr.c.started_at,
                    tr.c.lease_expires_at,
                    tr.c.completed,
                    tr.c.completed_version,
                    tr.c.operation_id,
                    tr.c.source_generation,
                    tr.c.protocol_version,
                    tr.c.binding_key_id,
                    tr.c.operation_status,
                    tr.c.attempts,
                )
                .where(tr.c.namespace == self.namespace, tr.c.session_id == session_id)
                .with_for_update()
            ).first()
            existing_rec: RotationRecord | None = None
            if rot is not None:
                existing_rec = RotationRecord(
                    owner=str(rot[0]),
                    old_refresh_digest=str(rot[1]),
                    started_at=_as_utc(rot[2]),
                    lease_expires_at=_as_utc(rot[3]),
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
                if not existing_rec.completed and _as_utc(rot[3]) > now:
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
            if rot is None:
                try:
                    with db.begin_nested():
                        db.execute(
                            tr.insert().values(
                                namespace=self.namespace,
                                session_id=session_id,
                                owner=rec.owner,
                                old_refresh_digest=rec.old_refresh_digest,
                                started_at=now,
                                lease_expires_at=lease_exp,
                                completed=False,
                                completed_version=None,
                                operation_id=rec.operation_id,
                                source_generation=rec.source_generation,
                                protocol_version=rec.protocol_version,
                                binding_key_id=rec.binding_key_id,
                                operation_status=rec.operation_status,
                                attempts=rec.attempts,
                            )
                        )
                except self._sa.exc.IntegrityError:
                    return RotationClaim(status="in_progress", session=sess)
            else:
                db.execute(
                    tr.update()
                    .where(tr.c.namespace == self.namespace, tr.c.session_id == session_id)
                    .values(
                        owner=rec.owner,
                        old_refresh_digest=rec.old_refresh_digest,
                        started_at=now,
                        lease_expires_at=lease_exp,
                        completed=False,
                        completed_version=None,
                        operation_id=rec.operation_id,
                        source_generation=rec.source_generation,
                        protocol_version=rec.protocol_version,
                        binding_key_id=rec.binding_key_id,
                        operation_status=rec.operation_status,
                        attempts=rec.attempts,
                    )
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
        ts = self._tables["sessions"]
        tr = self._tables["rotations"]
        now = utcnow()
        new_digest = (
            refresh_token_digest(updated.tokens.refresh_token)
            if updated.tokens.refresh_token
            else None
        )
        with self._session() as db:
            srow = db.execute(
                self._sa.select(ts.c.refresh_digest)
                .where(ts.c.namespace == self.namespace, ts.c.session_id == session_id)
                .with_for_update()
            ).first()
            if srow is None or srow[0] != old_refresh_digest:
                return False
            rot = db.execute(
                self._sa.select(
                    tr.c.owner, tr.c.old_refresh_digest, tr.c.lease_expires_at, tr.c.completed
                )
                .where(tr.c.namespace == self.namespace, tr.c.session_id == session_id)
                .with_for_update()
            ).first()
            if (
                rot is None
                or bool(rot[3])
                or rot[0] != owner
                or rot[1] != old_refresh_digest
                or _as_utc(rot[2]) <= now
            ):
                return False
            cur = db.execute(
                ts.update()
                .where(
                    ts.c.namespace == self.namespace,
                    ts.c.session_id == session_id,
                    ts.c.refresh_digest == old_refresh_digest,
                )
                .values(
                    version=updated.version,
                    refresh_digest=new_digest,
                    expires_at=updated.expires_at,
                    payload=self._encode_session(updated),
                )
            )
            if int(cur.rowcount or 0) != 1:
                return False
            db.execute(
                tr.update()
                .where(tr.c.namespace == self.namespace, tr.c.session_id == session_id)
                .values(completed=True, completed_version=updated.version)
            )
            return True

    def abandon_rotation(self, session_id: str, *, owner: str) -> None:
        tr = self._tables["rotations"]
        with self._session() as db:
            db.execute(
                tr.delete().where(
                    tr.c.namespace == self.namespace,
                    tr.c.session_id == session_id,
                    tr.c.owner == owner,
                    tr.c.completed.is_(False),
                )
            )

    def purge_expired(self) -> int:
        now = utcnow()
        with self._session() as db:
            total = 0
            for key in ("sessions", "locks", "deletion_jti"):
                t = self._tables[key]
                cur = db.execute(
                    t.delete().where(t.c.namespace == self.namespace, t.c.expires_at <= now)
                )
                total += int(cur.rowcount or 0)
            return total


class AsyncSQLAlchemyStorage:
    """Asynchronous SQLAlchemy 2 storage adapter using AsyncSession."""

    supports_durable_refresh_recovery = True

    def __init__(
        self,
        session_factory: Callable[[], Any] | None = None,
        *,
        external_session: Any = None,
        namespace: str = "default",
        encryption_key: SecretValue | bytes | None = None,
        previous_keys: Sequence[SecretValue | bytes] = (),
        keyring: StorageKeyRing | None = None,
    ) -> None:
        self._sa = require_optional("sqlalchemy", "sqlalchemy")
        require_optional("sqlalchemy.ext.asyncio", "sqlalchemy")
        if session_factory is None and external_session is None:
            raise ConfigurationError(
                "AsyncSQLAlchemyStorage requires session_factory or external_session"
            )
        self._factory = session_factory
        self._external_session = external_session
        self.namespace = namespace
        self._cipher = StorageCipher(
            encryption_key, keyring=keyring, previous_keys=previous_keys, require_key=True
        )
        self.metadata, self._tables = build_sqlalchemy_metadata()

    @asynccontextmanager
    async def _session(self) -> AsyncIterator[Any]:
        if self._external_session is not None:
            yield self._external_session
            await self._external_session.flush()
            return
        assert self._factory is not None
        sess = self._factory()
        try:
            yield sess
            await sess.commit()
        except Exception:
            await sess.rollback()
            raise
        finally:
            await sess.close()

    async def create_tables(self, async_engine: Any) -> None:
        async with async_engine.begin() as conn:
            await conn.run_sync(self.metadata.create_all)

    def _encode_session(self, session: LocalSession) -> str:
        return self._cipher.encrypt_text(
            json.dumps(session.to_dict(), separators=(",", ":")),
            aad=f"sess:{self.namespace}:{session.id}",
        )

    def _decode_session(self, session_id: str, payload: str) -> LocalSession:
        raw = self._cipher.decrypt_text(payload, aad=f"sess:{self.namespace}:{session_id}")
        return LocalSession.from_dict(json.loads(raw))

    async def create(self, session: LocalSession) -> None:
        t = self._tables["sessions"]
        if session.expires_at <= utcnow():
            raise StateError("cannot create expired session")
        digest = (
            refresh_token_digest(session.tokens.refresh_token)
            if session.tokens.refresh_token
            else None
        )
        async with self._session() as db:
            res = await db.execute(
                self._sa.select(t.c.session_id).where(
                    t.c.namespace == self.namespace, t.c.session_id == session.id
                )
            )
            if res.first() is not None:
                raise StateError("session id collision")
            await db.execute(
                t.insert().values(
                    namespace=self.namespace,
                    session_id=session.id,
                    subject=session.user.subject,
                    sid=session.user.session_id or "",
                    version=session.version,
                    refresh_digest=digest,
                    expires_at=session.expires_at,
                    payload=self._encode_session(session),
                )
            )

    async def get(self, session_id: str) -> LocalSession | None:
        t = self._tables["sessions"]
        now = utcnow()
        async with self._session() as db:
            res = await db.execute(
                self._sa.select(t.c.payload, t.c.expires_at).where(
                    t.c.namespace == self.namespace, t.c.session_id == session_id
                )
            )
            row = res.first()
            if row is None or _as_utc(row[1]) <= now:
                return None
            sess = self._decode_session(session_id, str(row[0]))
            return None if sess.is_expired() else sess

    async def replace(self, session: LocalSession, *, expected_version: int) -> bool:
        t = self._tables["sessions"]
        digest = (
            refresh_token_digest(session.tokens.refresh_token)
            if session.tokens.refresh_token
            else None
        )
        async with self._session() as db:
            cur = await db.execute(
                t.update()
                .where(
                    t.c.namespace == self.namespace,
                    t.c.session_id == session.id,
                    t.c.version == expected_version,
                )
                .values(
                    version=session.version,
                    refresh_digest=digest,
                    expires_at=session.expires_at,
                    payload=self._encode_session(session),
                )
            )
            return int(cur.rowcount or 0) == 1

    async def delete(self, session_id: str) -> None:
        ts = self._tables["sessions"]
        tr = self._tables["rotations"]
        async with self._session() as db:
            await db.execute(
                ts.delete().where(ts.c.namespace == self.namespace, ts.c.session_id == session_id)
            )
            await db.execute(
                tr.delete().where(tr.c.namespace == self.namespace, tr.c.session_id == session_id)
            )

    async def revoke_matching(self, subject: str | None, sid: str | None) -> int:
        if not subject and not sid:
            return 0
        t = self._tables["sessions"]
        conds = [t.c.namespace == self.namespace]
        if subject:
            conds.append(t.c.subject == subject)
        if sid:
            conds.append(t.c.sid == sid)
        async with self._session() as db:
            cur = await db.execute(t.delete().where(*conds))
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
        ts = self._tables["sessions"]
        tr = self._tables["rotations"]
        now = utcnow()
        async with self._session() as db:
            res = await db.execute(
                self._sa.select(ts.c.payload, ts.c.refresh_digest, ts.c.expires_at)
                .where(ts.c.namespace == self.namespace, ts.c.session_id == session_id)
                .with_for_update()
            )
            row = res.first()
            if row is None or _as_utc(row[2]) <= now:
                return RotationClaim(status="missing")
            sess = self._decode_session(session_id, str(row[0]))
            if row[1] != old_refresh_digest:
                return RotationClaim(status="completed", session=sess)
            rres = await db.execute(
                self._sa.select(
                    tr.c.owner,
                    tr.c.old_refresh_digest,
                    tr.c.started_at,
                    tr.c.lease_expires_at,
                    tr.c.completed,
                    tr.c.completed_version,
                    tr.c.operation_id,
                    tr.c.source_generation,
                    tr.c.protocol_version,
                    tr.c.binding_key_id,
                    tr.c.operation_status,
                    tr.c.attempts,
                )
                .where(tr.c.namespace == self.namespace, tr.c.session_id == session_id)
                .with_for_update()
            )
            rot = rres.first()
            existing_rec: RotationRecord | None = None
            if rot is not None:
                existing_rec = RotationRecord(
                    owner=str(rot[0]),
                    old_refresh_digest=str(rot[1]),
                    started_at=_as_utc(rot[2]),
                    lease_expires_at=_as_utc(rot[3]),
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
                if not existing_rec.completed and _as_utc(rot[3]) > now:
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
            if rot is None:
                try:
                    async with db.begin_nested():
                        await db.execute(
                            tr.insert().values(
                                namespace=self.namespace,
                                session_id=session_id,
                                owner=rec.owner,
                                old_refresh_digest=rec.old_refresh_digest,
                                started_at=now,
                                lease_expires_at=lease_exp,
                                completed=False,
                                completed_version=None,
                                operation_id=rec.operation_id,
                                source_generation=rec.source_generation,
                                protocol_version=rec.protocol_version,
                                binding_key_id=rec.binding_key_id,
                                operation_status=rec.operation_status,
                                attempts=rec.attempts,
                            )
                        )
                except self._sa.exc.IntegrityError:
                    return RotationClaim(status="in_progress", session=sess)
            else:
                await db.execute(
                    tr.update()
                    .where(tr.c.namespace == self.namespace, tr.c.session_id == session_id)
                    .values(
                        owner=rec.owner,
                        old_refresh_digest=rec.old_refresh_digest,
                        started_at=now,
                        lease_expires_at=lease_exp,
                        completed=False,
                        completed_version=None,
                        operation_id=rec.operation_id,
                        source_generation=rec.source_generation,
                        protocol_version=rec.protocol_version,
                        binding_key_id=rec.binding_key_id,
                        operation_status=rec.operation_status,
                        attempts=rec.attempts,
                    )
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
        ts = self._tables["sessions"]
        tr = self._tables["rotations"]
        now = utcnow()
        new_digest = (
            refresh_token_digest(updated.tokens.refresh_token)
            if updated.tokens.refresh_token
            else None
        )
        async with self._session() as db:
            sres = await db.execute(
                self._sa.select(ts.c.refresh_digest)
                .where(ts.c.namespace == self.namespace, ts.c.session_id == session_id)
                .with_for_update()
            )
            srow = sres.first()
            if srow is None or srow[0] != old_refresh_digest:
                return False
            rres = await db.execute(
                self._sa.select(
                    tr.c.owner, tr.c.old_refresh_digest, tr.c.lease_expires_at, tr.c.completed
                )
                .where(tr.c.namespace == self.namespace, tr.c.session_id == session_id)
                .with_for_update()
            )
            rot = rres.first()
            if (
                rot is None
                or bool(rot[3])
                or rot[0] != owner
                or rot[1] != old_refresh_digest
                or _as_utc(rot[2]) <= now
            ):
                return False
            cur = await db.execute(
                ts.update()
                .where(
                    ts.c.namespace == self.namespace,
                    ts.c.session_id == session_id,
                    ts.c.refresh_digest == old_refresh_digest,
                )
                .values(
                    version=updated.version,
                    refresh_digest=new_digest,
                    expires_at=updated.expires_at,
                    payload=self._encode_session(updated),
                )
            )
            if int(cur.rowcount or 0) != 1:
                return False
            await db.execute(
                tr.update()
                .where(tr.c.namespace == self.namespace, tr.c.session_id == session_id)
                .values(completed=True, completed_version=updated.version)
            )
            return True

    async def abandon_rotation(self, session_id: str, *, owner: str) -> None:
        tr = self._tables["rotations"]
        async with self._session() as db:
            await db.execute(
                tr.delete().where(
                    tr.c.namespace == self.namespace,
                    tr.c.session_id == session_id,
                    tr.c.owner == owner,
                    tr.c.completed.is_(False),
                )
            )

    # --- AsyncPendingAuthorizationStore ---
    async def put(self, request: AuthorizationRequest) -> None:
        t = self._tables["pending_auth"]
        now = utcnow()
        encoded = self._cipher.encrypt_text(
            json.dumps(request.to_dict(), separators=(",", ":")),
            aad=f"pending:{self.namespace}:{request.state}",
        )
        async with self._session() as db:
            await db.execute(
                t.delete().where(t.c.namespace == self.namespace, t.c.expires_at <= now)
            )
            try:
                async with db.begin_nested():
                    await db.execute(
                        t.insert().values(
                            namespace=self.namespace,
                            state=request.state,
                            expires_at=request.expires_at,
                            payload=encoded,
                        )
                    )
            except self._sa.exc.IntegrityError:
                raise StateError("authorization state collision") from None

    async def consume(self, state: str) -> AuthorizationRequest | None:
        t = self._tables["pending_auth"]
        now = utcnow()
        async with self._session() as db:
            res = await db.execute(
                self._sa.select(t.c.payload, t.c.expires_at)
                .where(t.c.namespace == self.namespace, t.c.state == state)
                .with_for_update()
            )
            row = res.first()
            if row is None:
                return None
            await db.execute(
                t.delete().where(t.c.namespace == self.namespace, t.c.state == state)
            )
            if _as_utc(row[1]) <= now:
                return None
            raw = self._cipher.decrypt_text(
                str(row[0]), aad=f"pending:{self.namespace}:{state}"
            )
            req = AuthorizationRequest.from_dict(json.loads(raw))
            return None if req.is_expired(now) else req

    # --- AsyncBackChannelOperationStore ---
    async def begin(self, jti: str, expires_at: datetime) -> str:
        t = self._tables["backchannel"]
        now = utcnow()
        async with self._session() as db:
            await db.execute(
                t.delete().where(t.c.namespace == self.namespace, t.c.expires_at <= now)
            )
            res = await db.execute(
                self._sa.select(t.c.status, t.c.expires_at)
                .where(t.c.namespace == self.namespace, t.c.jti == jti)
                .with_for_update()
            )
            row = res.first()
            if row is not None and _as_utc(row[1]) > now:
                return str(row[0])
            if row is not None:
                await db.execute(
                    t.delete().where(t.c.namespace == self.namespace, t.c.jti == jti)
                )
            try:
                async with db.begin_nested():
                    await db.execute(
                        t.insert().values(
                            namespace=self.namespace,
                            jti=jti,
                            status="in_progress",
                            expires_at=expires_at,
                        )
                    )
                return "started"
            except self._sa.exc.IntegrityError:
                again = await db.execute(
                    self._sa.select(t.c.status).where(
                        t.c.namespace == self.namespace, t.c.jti == jti
                    )
                )
                arow = again.first()
                return str(arow[0]) if arow is not None else "in_progress"

    async def complete(self, jti: str) -> None:
        t = self._tables["backchannel"]
        async with self._session() as db:
            await db.execute(
                t.update()
                .where(t.c.namespace == self.namespace, t.c.jti == jti)
                .values(status="completed")
            )

    async def abandon(self, jti: str) -> None:
        t = self._tables["backchannel"]
        async with self._session() as db:
            await db.execute(
                t.delete().where(
                    t.c.namespace == self.namespace,
                    t.c.jti == jti,
                    t.c.status == "in_progress",
                )
            )

    # --- AsyncDataDeletionStore ---
    async def consume_jti(self, jti: str, expires_at: datetime) -> bool:
        t = self._tables["deletion_jti"]
        now = utcnow()
        async with self._session() as db:
            await db.execute(
                t.delete().where(t.c.namespace == self.namespace, t.c.expires_at <= now)
            )
            try:
                async with db.begin_nested():
                    await db.execute(
                        t.insert().values(
                            namespace=self.namespace,
                            jti=jti,
                            expires_at=expires_at,
                        )
                    )
                return True
            except self._sa.exc.IntegrityError:
                return False

    async def get_receipt(self, request_id: str) -> dict[str, object] | None:
        t = self._tables["deletion_receipts"]
        async with self._session() as db:
            res = await db.execute(
                self._sa.select(t.c.payload).where(
                    t.c.namespace == self.namespace, t.c.request_id == request_id
                )
            )
            row = res.first()
            if row is None:
                return None
            raw = self._cipher.decrypt_text(
                str(row[0]), aad=f"del:{self.namespace}:{request_id}"
            )
            data = json.loads(raw)
            return dict(data) if isinstance(data, dict) else None

    async def save_receipt(self, request_id: str, receipt: dict[str, object]) -> None:
        t = self._tables["deletion_receipts"]
        encoded = self._cipher.encrypt_text(
            json.dumps(receipt, sort_keys=True),
            aad=f"del:{self.namespace}:{request_id}",
        )
        async with self._session() as db:
            try:
                async with db.begin_nested():
                    await db.execute(
                        t.insert().values(
                            namespace=self.namespace,
                            request_id=request_id,
                            payload=encoded,
                            created_at=utcnow(),
                        )
                    )
            except self._sa.exc.IntegrityError:
                pass

    # --- AsyncDistributedLock ---
    async def acquire(self, key: str, owner: str, ttl_seconds: float) -> bool:
        t = self._tables["locks"]
        now = utcnow()
        exp = now + timedelta(seconds=ttl_seconds)
        async with self._session() as db:
            await db.execute(
                t.delete().where(
                    t.c.namespace == self.namespace,
                    t.c.lock_key == key,
                    t.c.expires_at <= now,
                )
            )
            try:
                async with db.begin_nested():
                    await db.execute(
                        t.insert().values(
                            namespace=self.namespace,
                            lock_key=key,
                            owner=owner,
                            expires_at=exp,
                        )
                    )
                return True
            except self._sa.exc.IntegrityError:
                return False

    async def release(self, key: str, owner: str) -> bool:
        t = self._tables["locks"]
        async with self._session() as db:
            cur = await db.execute(
                t.delete().where(
                    t.c.namespace == self.namespace,
                    t.c.lock_key == key,
                    t.c.owner == owner,
                )
            )
            return int(cur.rowcount or 0) == 1

    # --- Async Credentials ---
    async def load_credentials(self) -> RegistrationState | None:
        t = self._tables["credentials"]
        async with self._session() as db:
            res = await db.execute(
                self._sa.select(t.c.payload).where(t.c.namespace == self.namespace)
            )
            row = res.first()
            if row is None:
                return None
            raw = self._cipher.decrypt_text(str(row[0]), aad=f"cred:{self.namespace}")
            return RegistrationState.from_storage_dict(json.loads(raw))

    async def save_credentials(
        self, state: RegistrationState, *, expected_version: int | None = None
    ) -> None:
        t = self._tables["credentials"]
        async with self._session() as db:
            res = await db.execute(
                self._sa.select(t.c.version)
                .where(t.c.namespace == self.namespace)
                .with_for_update()
            )
            row = res.first()
            prev_ver = int(row[0]) if row is not None else 0
            if expected_version is not None and prev_ver != expected_version:
                raise StateConflictError("credentials state version conflict")
            state.version = prev_ver + 1
            encoded = self._cipher.encrypt_text(
                json.dumps(state.to_storage_dict(), sort_keys=True),
                aad=f"cred:{self.namespace}",
            )
            if row is None:
                await db.execute(
                    t.insert().values(
                        namespace=self.namespace,
                        version=state.version,
                        payload=encoded,
                        updated_at=utcnow(),
                    )
                )
            else:
                cur = await db.execute(
                    t.update()
                    .where(t.c.namespace == self.namespace, t.c.version == prev_ver)
                    .values(version=state.version, payload=encoded, updated_at=utcnow())
                )
                if int(cur.rowcount or 0) != 1:
                    raise StateConflictError("credentials state concurrent update conflict")

    async def update_credentials(
        self, updater: Callable[[RegistrationState | None], RegistrationState]
    ) -> RegistrationState:
        t = self._tables["credentials"]
        async with self._session() as db:
            res = await db.execute(
                self._sa.select(t.c.version, t.c.payload)
                .where(t.c.namespace == self.namespace)
                .with_for_update()
            )
            row = res.first()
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
            if row is None:
                await db.execute(
                    t.insert().values(
                        namespace=self.namespace,
                        version=updated.version,
                        payload=encoded,
                        updated_at=utcnow(),
                    )
                )
            else:
                cur = await db.execute(
                    t.update()
                    .where(t.c.namespace == self.namespace, t.c.version == prev_ver)
                    .values(version=updated.version, payload=encoded, updated_at=utcnow())
                )
                if int(cur.rowcount or 0) != 1:
                    raise StateConflictError("credentials state concurrent update conflict")
            return updated

    def credentials_store(self) -> AsyncSQLAlchemyCredentialsStore:
        """Return an AsyncCredentialsStore adapter backed by this AsyncSQLAlchemyStorage."""
        return AsyncSQLAlchemyCredentialsStore(self)

    async def purge_expired(self) -> int:
        now = utcnow()
        async with self._session() as db:
            total = 0
            for key in ("sessions", "locks", "deletion_jti", "pending_auth", "backchannel"):
                t = self._tables[key]
                cur = await db.execute(
                    t.delete().where(t.c.namespace == self.namespace, t.c.expires_at <= now)
                )
                total += int(cur.rowcount or 0)
            return total


class AsyncSQLAlchemyCredentialsStore:
    """AsyncCredentialsStore adapter backed by AsyncSQLAlchemyStorage."""

    def __init__(self, storage: AsyncSQLAlchemyStorage) -> None:
        self._storage = storage

    async def load(self) -> RegistrationState | None:
        return await self._storage.load_credentials()

    async def save(
        self, state: RegistrationState, *, expected_version: int | None = None
    ) -> None:
        await self._storage.save_credentials(state, expected_version=expected_version)

    async def update(
        self, updater: Callable[[RegistrationState | None], RegistrationState]
    ) -> RegistrationState:
        return await self._storage.update_credentials(updater)
