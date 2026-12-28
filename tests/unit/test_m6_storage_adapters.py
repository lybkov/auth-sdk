"""Tests for SQLiteStorage, SQLAlchemyStorage, and migrate_storage (S05-S20)."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import sessionmaker

from lybkov_auth import (
    LocalSession,
    OAuthTokens,
    RegistrationState,
    StateConflictError,
    UserContext,
)
from lybkov_auth.models.common import utcnow
from lybkov_auth.storage import (
    AsyncSQLAlchemyStorage,
    SQLAlchemyStorage,
    SQLiteStorage,
    migrate_storage,
)


def test_sqlite_storage_and_universal_migration_s05_to_s07_s15_to_s20(tmp_path: Path) -> None:
    db_path = tmp_path / "auth.sqlite3"
    sqlite_store = SQLiteStorage(
        db_path,
        namespace="app-a",
        encryption_key=b"q" * 32,
    )
    assert (db_path.stat().st_mode & 0o777) == 0o600
    assert sqlite_store.schema_version() == 1

    # Credentials CAS
    sqlite_store.save(RegistrationState(app_id="app-a", client_id="cid-1"))
    with pytest.raises(StateConflictError):
        sqlite_store.save(RegistrationState(app_id="app-a", client_id="cid-2"), expected_version=99)

    # Sessions + rotation + locks
    now = utcnow()
    sess = LocalSession(
        id="sq-sess-1",
        csrf_token="csrf-1",
        user=UserContext(
            subject="u1", session_id="sid-1", session_expires_at=now + timedelta(hours=1)
        ),
        tokens=OAuthTokens(
            access_token="at-1", token_type="Bearer", expires_in=300, refresh_token="rt-1"
        ),
        created_at=now,
        expires_at=now + timedelta(hours=1),
    )
    sqlite_store.create(sess)
    assert sqlite_store.get("sq-sess-1") is not None
    assert sqlite_store.acquire("lk", "owner-1", 5.0) is True
    assert sqlite_store.acquire("lk", "owner-2", 5.0) is False
    assert sqlite_store.release("lk", "owner-1") is True

    # S18-S20: Universal migration SQLite -> SQLAlchemy (dry-run + actual + idempotent)
    engine = create_engine(f"sqlite:///{tmp_path / 'sa.sqlite3'}")
    SessionLocal = sessionmaker(bind=engine)
    sa_store = SQLAlchemyStorage(
        SessionLocal, namespace="app-a", encryption_key=b"s" * 32
    )
    sa_store.create_tables(engine)

    dry = migrate_storage(sqlite_store, sa_store, dry_run=True)
    assert dry.credentials_status == "would_migrate"
    assert dry.migrated_sessions == 1
    assert sa_store.load() is None

    real = migrate_storage(sqlite_store, sa_store, dry_run=False, verify=True)
    assert real.credentials_status == "migrated"
    assert real.migrated_sessions == 1
    assert real.verified is True
    assert sa_store.get("sq-sess-1") is not None
    # Source preserved
    assert sqlite_store.get("sq-sess-1") is not None

    # Idempotent repeat
    repeat = migrate_storage(sqlite_store, sa_store, dry_run=False)
    assert repeat.credentials_status == "already_migrated"
    assert repeat.migrated_sessions == 0
    assert repeat.skipped_sessions == 1
    engine.dispose()


def test_sqlalchemy_external_session_no_auto_commit_s11_s13_s14(tmp_path: Path) -> None:
    engine = create_engine(f"sqlite:///{tmp_path / 'sa_ext.sqlite3'}")
    SessionLocal = sessionmaker(bind=engine)
    sa_init = SQLAlchemyStorage(SessionLocal, encryption_key=b"e" * 32)
    sa_init.create_tables(engine)

    with SessionLocal() as ext_db:
        ext_store = SQLAlchemyStorage(
            external_session=ext_db, namespace="ext", encryption_key=b"e" * 32
        )
        ext_store.save(RegistrationState(app_id="ext", client_id="cid-ext"))
        # Caller rolls back outer transaction -> SDK change is rolled back cleanly!
        ext_db.rollback()

    assert sa_init.load() is None
    engine.dispose()


@pytest.mark.asyncio
async def test_async_sqlalchemy_storage_s12(tmp_path: Path) -> None:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'sa_async.sqlite3'}")
    async_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    store = AsyncSQLAlchemyStorage(
        async_factory, namespace="async-app", encryption_key=b"a" * 32
    )
    await store.create_tables(engine)

    now = utcnow()
    sess = LocalSession(
        id="asa-1",
        csrf_token="csrf",
        user=UserContext(subject="u1", session_expires_at=now + timedelta(hours=1)),
        tokens=OAuthTokens(access_token="at", token_type="Bearer", expires_in=300),
        created_at=now,
        expires_at=now + timedelta(hours=1),
    )
    await store.create(sess)
    loaded = await store.get("asa-1")
    assert loaded is not None and loaded.user.subject == "u1"
    await engine.dispose()
