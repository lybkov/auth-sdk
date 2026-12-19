"""Integration tests against real Auth M4.1 (PostgreSQL + Redis)."""

from __future__ import annotations

import os
from datetime import timedelta
from uuid import uuid4

import pytest

from lybkov_auth import (
    AsyncAuthClient,
    AsyncRedisSessionStore,
    AuthClient,
    AuthConfig,
    AuthenticationError,
    LocalSession,
    OAuthTokens,
    RedisBackChannelStore,
    RedisDataDeletionStore,
    RedisDistributedLock,
    RedisSessionStore,
    SecretValue,
    UserContext,
    migrate_redis_sessions,
)
from lybkov_auth.models.common import utcnow

REAL_AUTH_ISSUER = os.getenv("LYBKOV_TEST_ISSUER", "")
REAL_REDIS_URL = os.getenv("LYBKOV_TEST_REDIS_URL", "")
REAL_CLIENT_ID = os.getenv("LYBKOV_TEST_CLIENT_ID", "")
REAL_CLIENT_SECRET = os.getenv("LYBKOV_TEST_CLIENT_SECRET", "")
REAL_ACCESS_TOKEN = os.getenv("LYBKOV_TEST_ACCESS_TOKEN", "")
REAL_REFRESH_TOKEN = os.getenv("LYBKOV_TEST_REFRESH_TOKEN", "")


@pytest.mark.integration
def test_real_redis_stores_and_migration_t47_t49_t60() -> None:
    if not REAL_REDIS_URL:
        pytest.skip("LYBKOV_TEST_REDIS_URL not set")

    cfg = AuthConfig(
        issuer="https://auth.example.test",
        client_id="redis-test-client",
        client_secret=SecretValue("redis-secret-0123456789abcdef0123456789"),
    )
    store = RedisSessionStore(REAL_REDIS_URL, config=cfg)
    bcl = RedisBackChannelStore(REAL_REDIS_URL, config=cfg)
    lock = RedisDistributedLock(REAL_REDIS_URL, config=cfg)
    del_store = RedisDataDeletionStore(REAL_REDIS_URL, config=cfg)

    try:
        now = utcnow()
        sess = LocalSession(
            id="real-sess-1",
            csrf_token="csrf-1",
            user=UserContext(
                subject="550e8400-e29b-41d4-a716-446655440000",
                session_id="sid-1",
                session_expires_at=now + timedelta(minutes=10),
            ),
            tokens=OAuthTokens(
                access_token="at-1",
                token_type="Bearer",
                expires_in=300,
                refresh_token="rt-1",
            ),
            created_at=now,
            expires_at=now + timedelta(minutes=10),
        )
        store.delete("real-sess-1")
        store.create(sess)
        loaded = store.get("real-sess-1")
        assert loaded is not None and loaded.user.subject == sess.user.subject

        # Distributed lock
        assert lock.acquire("l1", "owner-a", 5.0) is True
        assert lock.acquire("l1", "owner-b", 5.0) is False
        assert lock.release("l1", "owner-a") is True

        # Backchannel store
        bcl_jti = f"jti-{uuid4().hex}"
        assert bcl.begin(bcl_jti, now + timedelta(minutes=5)) == "started"
        bcl.complete(bcl_jti)
        assert bcl.begin(bcl_jti, now + timedelta(minutes=5)) == "completed"

        # Data deletion replay & receipt
        del_jti = f"del-jti-{uuid4().hex}"
        assert del_store.consume_jti(del_jti, now + timedelta(minutes=5)) is True
        assert del_store.consume_jti(del_jti, now + timedelta(minutes=5)) is False
        del_store.save_receipt("req-real-1", {"request_id": "req-real-1", "status": "accepted"})
        assert del_store.get_receipt("req-real-1") is not None

        # Migration from legacy auth_sdk:v1 keyspace to lybkov_auth:v1
        legacy_store = RedisSessionStore(REAL_REDIS_URL, config=cfg, key_prefix="auth_sdk:v1")
        legacy_id = f"legacy-sess-{uuid4().hex}"
        legacy_sess = LocalSession(
            id=legacy_id,
            csrf_token="csrf-leg",
            user=sess.user,
            tokens=sess.tokens,
            created_at=now,
            expires_at=now + timedelta(minutes=10),
        )
        legacy_store.create(legacy_sess)
        mig = migrate_redis_sessions(
            REAL_REDIS_URL,
            source_config=cfg,
            source_prefix="auth_sdk:v1",
            target_prefix="lybkov_auth:v1",
        )
        assert mig.migrated_sessions >= 1
        assert store.get(legacy_id) is not None
        # The migration atomically moves the record into the target namespace.
        assert legacy_store.get(legacy_id) is None
        legacy_store.close()
    finally:
        store.close()
        bcl.close()
        lock.close()
        del_store.close()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_real_auth_m4_1_end_to_end() -> None:
    if not REAL_AUTH_ISSUER or not REAL_CLIENT_ID or not REAL_CLIENT_SECRET:
        pytest.skip("Real Auth M4.1 server env not configured")

    cfg = AuthConfig(
        issuer=REAL_AUTH_ISSUER,
        application_slug="m5-real-app",
        application_name="M5 Real App",
        application_url="http://127.0.0.1:18000",
        application_version="0.1.0",
        client_id=REAL_CLIENT_ID,
        client_secret=SecretValue(REAL_CLIENT_SECRET),
        redirect_uri="http://127.0.0.1:18000/callback",
        data_deletion_handler_uri="http://127.0.0.1:18000/data-deletion",
        scopes=("openid", "profile", "email", "offline_access"),
        verify_tls=False,
        cookie_secure=False,
        allow_private_network=True,
    )

    # Sync client against real Auth M4.1
    with AuthClient(cfg) as auth:
        compat = auth.initialize()
        assert compat.auth_api_version == "v1"
        assert compat.status in {"full", "missing_optional", "unknown", "partial"}
        jwks = auth.discovery.get_jwks()
        assert len(jwks) >= 1

        # Diagnostics report against real Auth M4.1
        diag_res = auth.diagnostics.send_report()
        assert diag_res is not None
        assert diag_res.accepted is True

        # Data deletion capability registration against real Auth M4.1
        cap_res = auth.data_deletion.register_capability(
            handler_uri="https://m5-real.example.test/data-deletion", enabled=True
        )
        assert cap_res is not None

        # Online access validation against real Auth M4.1
        if REAL_ACCESS_TOKEN:
            dec = auth.access.require(REAL_ACCESS_TOKEN)
            assert dec.active is True
            assert dec.user is not None
            profile = auth.profile.get_profile(REAL_ACCESS_TOKEN)
            assert profile.subject == dec.user.subject

        with pytest.raises(AuthenticationError):
            auth.access.require("invalid-token-xyz")

    # Async client against real Auth M4.1
    redis_store = AsyncRedisSessionStore(REAL_REDIS_URL, config=cfg) if REAL_REDIS_URL else None
    try:
        async with AsyncAuthClient(cfg, session_store=redis_store) as async_auth:
            compat_a = await async_auth.initialize()
            assert compat_a.auth_api_version == "v1"
            if REAL_ACCESS_TOKEN:
                dec_a = await async_auth.access.require(REAL_ACCESS_TOKEN)
                assert dec_a.active is True
    finally:
        if redis_store is not None:
            await redis_store.aclose()
