"""SQLAlchemy 2 storage adapters (Sync Session and AsyncSession) with Alembic metadata."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta
from typing import Any

from .._optional import require_optional
from ..config import SecretValue
from ..exceptions import ConfigurationError, StateConflictError, StateError
from ..models.common import utcnow
from ..models.registration import RegistrationState
from ..models.session import LocalSession
from .crypto import StorageCipher
from .interfaces import RotationClaim, RotationRecord, refresh_token_digest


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
    tables = {
        "credentials": credentials,
        "sessions": sessions,
        "rotations": rotations,
        "locks": locks,
        "deletion_jti": deletion_jti,
        "deletion_receipts": deletion_receipts,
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

    def __init__(
        self,
        session_factory: Callable[[], Any] | None = None,
        *,
        external_session: Any = None,
        namespace: str = "default",
        encryption_key: SecretValue | bytes | None = None,
    ) -> None:
        self._sa = require_optional("sqlalchemy", "sqlalchemy")
        if session_factory is None and external_session is None:
            raise ConfigurationError(
                "SQLAlchemyStorage requires session_factory or external_session"
            )
        self._factory = session_factory
        self._external_session = external_session
        self.namespace = namespace
        self._cipher = StorageCipher(encryption_key)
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
                    tr.c.owner, tr.c.old_refresh_digest, tr.c.lease_expires_at, tr.c.completed
                )
                .where(tr.c.namespace == self.namespace, tr.c.session_id == session_id)
                .with_for_update()
            ).first()
            if rot is not None:
                if bool(rot[3]) and rot[1] == old_refresh_digest:
                    return RotationClaim(status="completed", session=sess)
                if not bool(rot[3]) and _as_utc(rot[2]) > now:
                    return RotationClaim(status="in_progress", session=sess)
            lease_exp = now + timedelta(seconds=lease_ttl_seconds)
            if rot is None:
                try:
                    with db.begin_nested():
                        db.execute(
                            tr.insert().values(
                                namespace=self.namespace,
                                session_id=session_id,
                                owner=owner,
                                old_refresh_digest=old_refresh_digest,
                                started_at=now,
                                lease_expires_at=lease_exp,
                                completed=False,
                                completed_version=None,
                            )
                        )
                except self._sa.exc.IntegrityError:
                    return RotationClaim(status="in_progress", session=sess)
            else:
                db.execute(
                    tr.update()
                    .where(tr.c.namespace == self.namespace, tr.c.session_id == session_id)
                    .values(
                        owner=owner,
                        old_refresh_digest=old_refresh_digest,
                        started_at=now,
                        lease_expires_at=lease_exp,
                        completed=False,
                        completed_version=None,
                    )
                )
            return RotationClaim(
                status="acquired",
                session=sess,
                record=RotationRecord(
                    owner=owner,
                    old_refresh_digest=old_refresh_digest,
                    started_at=now,
                    lease_expires_at=lease_exp,
                ),
            )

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
            rot = db.execute(
                self._sa.select(
                    tr.c.owner, tr.c.old_refresh_digest, tr.c.lease_expires_at, tr.c.completed
                ).where(tr.c.namespace == self.namespace, tr.c.session_id == session_id)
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

    def __init__(
        self,
        session_factory: Callable[[], Any] | None = None,
        *,
        external_session: Any = None,
        namespace: str = "default",
        encryption_key: SecretValue | bytes | None = None,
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
        self._cipher = StorageCipher(encryption_key)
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
                    tr.c.owner, tr.c.old_refresh_digest, tr.c.lease_expires_at, tr.c.completed
                )
                .where(tr.c.namespace == self.namespace, tr.c.session_id == session_id)
                .with_for_update()
            )
            rot = rres.first()
            if rot is not None:
                if bool(rot[3]) and rot[1] == old_refresh_digest:
                    return RotationClaim(status="completed", session=sess)
                if not bool(rot[3]) and _as_utc(rot[2]) > now:
                    return RotationClaim(status="in_progress", session=sess)
            lease_exp = now + timedelta(seconds=lease_ttl_seconds)
            if rot is None:
                try:
                    async with db.begin_nested():
                        await db.execute(
                            tr.insert().values(
                                namespace=self.namespace,
                                session_id=session_id,
                                owner=owner,
                                old_refresh_digest=old_refresh_digest,
                                started_at=now,
                                lease_expires_at=lease_exp,
                                completed=False,
                                completed_version=None,
                            )
                        )
                except self._sa.exc.IntegrityError:
                    return RotationClaim(status="in_progress", session=sess)
            else:
                await db.execute(
                    tr.update()
                    .where(tr.c.namespace == self.namespace, tr.c.session_id == session_id)
                    .values(
                        owner=owner,
                        old_refresh_digest=old_refresh_digest,
                        started_at=now,
                        lease_expires_at=lease_exp,
                        completed=False,
                        completed_version=None,
                    )
                )
            return RotationClaim(
                status="acquired",
                session=sess,
                record=RotationRecord(
                    owner=owner,
                    old_refresh_digest=old_refresh_digest,
                    started_at=now,
                    lease_expires_at=lease_exp,
                ),
            )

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
            rres = await db.execute(
                self._sa.select(
                    tr.c.owner, tr.c.old_refresh_digest, tr.c.lease_expires_at, tr.c.completed
                ).where(tr.c.namespace == self.namespace, tr.c.session_id == session_id)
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
