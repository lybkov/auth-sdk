"""Real PostgreSQL + asyncpg integration tests for R00.1.1 (R00.1.1.01-R00.1.1.10)."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from lybkov_auth.config import SecretValue
from lybkov_auth.models.registration import RegistrationState
from lybkov_auth.models.session import AuthorizationRequest, LocalSession
from lybkov_auth.models.tokens import OAuthTokens
from lybkov_auth.models.user import UserContext
from lybkov_auth.storage.interfaces import refresh_token_digest
from lybkov_auth.storage.sqlalchemy import (
    AsyncSQLAlchemyCredentialsStore,
    AsyncSQLAlchemyStorage,
)
from tests.integration.conftest import require_integration_env

PG_ASYNC_DSN = require_integration_env("AUTH_SDK_TEST_PG_ASYNC_DSN")

pytestmark = pytest.mark.skipif(
    not PG_ASYNC_DSN,
    reason="AUTH_SDK_TEST_PG_ASYNC_DSN is not set",
)


def _make_session(session_id: str | None = None, refresh_token: str = "rt-initial") -> LocalSession:  # noqa: S107
    now = datetime.now(UTC)
    return LocalSession(
        id=session_id or f"sess-{uuid.uuid4().hex}",
        csrf_token="csrf-123",
        user=UserContext(
            issuer="https://auth.example.test",
            subject="user-42",
            role="owner",
            roles=("owner",),
            permissions=("app.manage",),
            scopes=("openid", "profile"),
            session_id="upstream-sess-1",
            application_id="app-1",
            client_id="client-1",
        ),
        tokens=OAuthTokens(
            access_token="at-initial",
            token_type="Bearer",
            expires_in=900,
            refresh_token=refresh_token,
            scopes=("openid", "profile"),
            id_token="id-initial",
            obtained_at=now,
        ),
        created_at=now,
        expires_at=now + timedelta(hours=1),
        version=1,
    )


async def _make_storage(dsn: str | None = None, namespace: str | None = None):
    engine = create_async_engine(dsn or PG_ASYNC_DSN, pool_pre_ping=True)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    ns = namespace or f"ns-{uuid.uuid4().hex[:10]}"
    storage = AsyncSQLAlchemyStorage(factory, namespace=ns, encryption_key=b"0" * 32)
    await storage.create_tables(engine)
    return engine, factory, storage


@pytest.mark.asyncio
async def test_r00_1_1_01_02_03_init_sessions_and_credentials() -> None:
    """R00.1.1.01-03: schema init, session CRUD, and credentials CRUD on postgresql+asyncpg."""
    engine, _, storage = await _make_storage()
    try:
        creds_store = AsyncSQLAlchemyCredentialsStore(storage)

        # R00.1.1.02: session create / get / update / delete
        sess = _make_session()
        await storage.create(sess)
        loaded = await storage.get(sess.id)
        assert loaded is not None
        assert loaded.id == sess.id
        assert loaded.user.subject == "user-42"
        assert loaded.tokens.refresh_token == "rt-initial"

        updated_sess = LocalSession(
            id=loaded.id,
            csrf_token=loaded.csrf_token,
            user=loaded.user,
            tokens=OAuthTokens(
                access_token="at-updated",
                token_type=loaded.tokens.token_type,
                expires_in=loaded.tokens.expires_in,
                refresh_token=loaded.tokens.refresh_token,
                scopes=loaded.tokens.scopes,
                id_token=loaded.tokens.id_token,
                obtained_at=loaded.tokens.obtained_at,
            ),
            created_at=loaded.created_at,
            expires_at=loaded.expires_at,
            version=2,
        )
        assert await storage.replace(updated_sess, expected_version=1) is True
        reloaded = await storage.get(sess.id)
        assert reloaded is not None
        assert reloaded.version == 2
        assert reloaded.tokens.access_token == "at-updated"

        await storage.delete(sess.id)
        assert await storage.get(sess.id) is None

        # R00.1.1.03: credentials save / load / update
        state = RegistrationState(
            app_id="demo-app",
            status="approved",
            client_id="cid-1",
            client_secret=SecretValue("csec-1"),
            version=1,
        )
        await creds_store.save(state)
        loaded_state = await creds_store.load()
        assert loaded_state is not None
        assert loaded_state.client_id == "cid-1"
        assert loaded_state.client_secret is not None
        assert loaded_state.client_secret.get_secret_value() == "csec-1"

        def _bump(cur: RegistrationState | None) -> RegistrationState:
            assert cur is not None
            return RegistrationState(
                app_id=cur.app_id,
                status=cur.status,
                client_id="cid-2",
                client_secret=SecretValue("csec-2"),
                version=cur.version + 1,
            )

        updated_state = await creds_store.update(_bump)
        assert updated_state.client_id == "cid-2"
        assert updated_state.version == 2
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_r00_1_1_04_for_update_locking() -> None:
    """R00.1.1.04: verify FOR UPDATE row-level lock serializes concurrent updates."""
    engine, factory, storage = await _make_storage()
    try:
        sess = _make_session()
        await storage.create(sess)
        ts = storage._tables["sessions"]
        sa = storage._sa

        holder_locked = asyncio.Event()
        release_holder = asyncio.Event()
        order: list[str] = []

        async def _holder() -> None:
            async with factory() as db:
                await db.execute(
                    sa.select(ts.c.session_id)
                    .where(ts.c.namespace == storage.namespace, ts.c.session_id == sess.id)
                    .with_for_update()
                )
                order.append("holder_locked")
                holder_locked.set()
                await release_holder.wait()
                await asyncio.sleep(0.05)
                order.append("holder_committing")
                await db.commit()

        async def _waiter() -> None:
            await holder_locked.wait()
            async with factory() as db:
                await db.execute(
                    sa.select(ts.c.session_id)
                    .where(ts.c.namespace == storage.namespace, ts.c.session_id == sess.id)
                    .with_for_update()
                )
                order.append("waiter_acquired")
                await db.commit()

        t1 = asyncio.create_task(_holder())
        t2 = asyncio.create_task(_waiter())
        await holder_locked.wait()
        await asyncio.sleep(0.05)
        release_holder.set()
        await asyncio.gather(t1, t2)

        assert order == ["holder_locked", "holder_committing", "waiter_acquired"]
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_r00_1_1_05_06_concurrent_refresh_and_rotation() -> None:
    """R00.1.1.05-06: concurrent token refresh lease and Refresh Token Rotation."""
    engine, _, storage = await _make_storage()
    try:
        sess = _make_session(refresh_token="rt-1")
        await storage.create(sess)

        old_digest = refresh_token_digest("rt-1")
        claim1, claim2 = await asyncio.gather(
            storage.begin_rotation(
                sess.id,
                owner="worker-a",
                old_refresh_digest=old_digest,
                lease_ttl_seconds=10,
                operation_id="op-1",
            ),
            storage.begin_rotation(
                sess.id,
                owner="worker-b",
                old_refresh_digest=old_digest,
                lease_ttl_seconds=10,
                operation_id="op-2",
            ),
        )
        statuses = sorted([claim1.status, claim2.status])
        assert statuses == ["acquired", "in_progress"]

        winner_owner = (
            claim1.record.owner if claim1.status == "acquired" else claim2.record.owner
        )
        assert winner_owner in {"worker-a", "worker-b"}

        rotated = LocalSession(
            id=sess.id,
            csrf_token=sess.csrf_token,
            user=sess.user,
            tokens=OAuthTokens(
                access_token="at-2",
                token_type="Bearer",
                expires_in=900,
                refresh_token="rt-2",
                scopes=sess.tokens.scopes,
                id_token=sess.tokens.id_token,
                obtained_at=sess.tokens.obtained_at,
            ),
            created_at=sess.created_at,
            expires_at=sess.expires_at,
            version=2,
        )
        completed = await storage.complete_rotation(
            sess.id,
            owner=winner_owner,
            old_refresh_digest=old_digest,
            updated=rotated,
        )
        assert completed is True
        saved = await storage.get(sess.id)
        assert saved is not None
        assert saved.tokens.refresh_token == "rt-2"
        assert saved.version == 2

        stale_claim = await storage.begin_rotation(
            sess.id,
            owner="worker-c",
            old_refresh_digest=old_digest,
            lease_ttl_seconds=10,
            operation_id="op-3",
        )
        assert stale_claim.status == "completed"
        assert stale_claim.session is not None
        assert stale_claim.session.tokens.refresh_token == "rt-2"
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_r00_1_1_07_single_use_oauth_state_concurrent() -> None:
    """R00.1.1.07: single-use OAuth state under concurrent consume() calls."""
    engine, _, storage = await _make_storage()
    try:
        now = datetime.now(UTC)
        req = AuthorizationRequest(
            state="state-unique-1",
            nonce="nonce-1",
            code_verifier="verifier-1",
            code_challenge="challenge-1",
            redirect_uri="https://app.example.test/auth/callback",
            scopes=("openid", "profile"),
            created_at=now,
            expires_at=now + timedelta(minutes=5),
            return_to="/dashboard",
        )
        await storage.put(req)

        results = await asyncio.gather(*[storage.consume("state-unique-1") for _ in range(8)])
        consumed = [r for r in results if r is not None]
        assert len(consumed) == 1
        assert consumed[0].return_to == "/dashboard"
        assert await storage.consume("state-unique-1") is None
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_r00_1_1_08_transaction_rollback_on_error() -> None:
    """R00.1.1.08: transaction and SAVEPOINT rollback on errors leave DB clean."""
    engine, _, storage = await _make_storage()
    try:
        creds_store = AsyncSQLAlchemyCredentialsStore(storage)
        initial = RegistrationState(
            app_id="demo-app",
            status="approved",
            client_id="cid-keep",
            client_secret=SecretValue("csec-keep"),
            version=1,
        )
        await creds_store.save(initial)

        def _failing_updater(_: RegistrationState | None) -> RegistrationState:
            raise RuntimeError("boom inside updater")

        with pytest.raises(RuntimeError, match="boom inside updater"):
            await creds_store.update(_failing_updater)

        loaded = await creds_store.load()
        assert loaded is not None
        assert loaded.client_id == "cid-keep"
        assert loaded.version == 1

        sess = _make_session()
        with pytest.raises(RuntimeError, match="forced failure"):
            async with storage._session() as db:
                t = storage._tables["sessions"]
                await db.execute(
                    t.insert().values(
                        namespace=storage.namespace,
                        session_id=sess.id,
                        subject="user-42",
                        sid="upstream-sess-1",
                        version=1,
                        payload="corrupt",
                        expires_at=sess.expires_at,
                    )
                )
                raise RuntimeError("forced failure")
        assert await storage.get(sess.id) is None
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_r00_1_1_09_recovery_after_temporary_postgres_unavailability() -> None:
    """R00.1.1.09: pool recovery after transient connection failure / termination."""
    engine, _, storage = await _make_storage()
    try:
        sess = _make_session()
        await storage.create(sess)

        sa = storage._sa
        async with engine.connect() as conn:
            await conn.execute(
                sa.text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = current_database() AND pid <> pg_backend_pid()"
                )
            )
            await conn.commit()

        loaded = await storage.get(sess.id)
        assert loaded is not None
        assert loaded.id == sess.id
    finally:
        await engine.dispose()
