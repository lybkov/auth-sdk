"""Integration tests for PostgreSQLStorage, original auth-sdk migration, and real Auth M4.1."""

from __future__ import annotations

import os
import sys
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

import psycopg_pool
import pytest

from lybkov_auth import (
    AuthClient,
    AuthConfig,
    FileCredentialsStore,
    LocalSession,
    OAuthTokens,
    RedisSessionStore,
    SecretValue,
    UserContext,
    migrate_credentials_file,
    migrate_redis_sessions,
)
from lybkov_auth.models.common import utcnow
from lybkov_auth.storage import AsyncPostgreSQLStorage, PostgreSQLStorage

REAL_PG_DSN = os.getenv("LYBKOV_TEST_POSTGRES_DSN", "")
REAL_REDIS_URL = os.getenv("LYBKOV_TEST_REDIS_URL", "")
REAL_AUTH_ISSUER = os.getenv("LYBKOV_TEST_ISSUER", "")
REAL_CLIENT_ID = os.getenv("LYBKOV_TEST_CLIENT_ID", "")
REAL_CLIENT_SECRET = os.getenv("LYBKOV_TEST_CLIENT_SECRET", "")
ORIG_SDK_PATH = os.getenv("LYBKOV_ORIG_SDK_PATH", "/Users/andrey/Develop/auth/sdk/python")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_postgresql_sync_and_async_storage_s01_to_s04_s14() -> None:
    if not REAL_PG_DSN:
        pytest.skip("LYBKOV_TEST_POSTGRES_DSN not set")

    ns = f"pg-{uuid4().hex[:8]}"
    ext_pool = psycopg_pool.ConnectionPool(REAL_PG_DSN, open=True)
    try:
        pg = PostgreSQLStorage(
            pool=ext_pool, namespace=ns, encryption_key=SecretValue("pg-key-123")
        )
        pg.migrate()

        from lybkov_auth import RegistrationState

        pg.save(RegistrationState(app_id=ns, client_id="pg-cid-1"))
        loaded = pg.load()
        assert loaded is not None and loaded.client_id == "pg-cid-1"

        now = utcnow()
        sess = LocalSession(
            id=f"pg-s-{uuid4().hex[:8]}",
            csrf_token="csrf-pg",
            user=UserContext(
                subject="u-pg", session_id="sid-pg", session_expires_at=now + timedelta(hours=1)
            ),
            tokens=OAuthTokens(
                access_token="at-pg", token_type="Bearer", expires_in=300, refresh_token="rt-pg"
            ),
            created_at=now,
            expires_at=now + timedelta(hours=1),
        )
        pg.create(sess)
        assert pg.get(sess.id) is not None
        assert pg.acquire("lk", "own-1", 5.0) is True
        assert pg.acquire("lk", "own-2", 5.0) is False
        assert pg.release("lk", "own-1") is True
        # Closing storage with external pool MUST NOT close external pool (S14)
        pg.close()
        with ext_pool.connection() as conn:
            assert conn.execute("SELECT 1").fetchone() == (1,)

        # Async PostgreSQL
        apg = AsyncPostgreSQLStorage(
            REAL_PG_DSN, namespace=ns, encryption_key=SecretValue("pg-key-123")
        )
        try:
            await apg.migrate()
            got = await apg.get(sess.id)
            assert got is not None and got.user.subject == "u-pg"
        finally:
            await apg.aclose()
    finally:
        ext_pool.close()


@pytest.mark.integration
def test_original_auth_sdk_migration_r26_to_r30(tmp_path: Path) -> None:
    if not REAL_REDIS_URL or not Path(ORIG_SDK_PATH).is_dir():
        pytest.skip("Real Redis or original auth-sdk path not available")

    if ORIG_SDK_PATH not in sys.path:
        sys.path.insert(0, ORIG_SDK_PATH)
    import auth_sdk  # type: ignore[import-not-found]

    # 1. Original SDK creates registration state & active Redis session
    orig_reg_path = tmp_path / "orig_reg.json"
    orig_store = auth_sdk.FileRegistrationStore(orig_reg_path)
    priv = auth_sdk.generate_instance_keypair()
    orig_store.save(
        auth_sdk.RegistrationState(
            app_id="orig-app",
            instance_private_jwk=priv,
            request_id="req-orig-1",
            status="approved",
            oauth_client_id="oauth-uuid-orig",
            client_id="orig-client-id",
            client_secret=auth_sdk.SecretValue("orig-secret-value-0123456789"),
            approved_scopes=("openid", "profile", "offline_access"),
        )
    )
    orig_cfg = auth_sdk.AuthConfig(
        issuer="https://auth.lybkov.ru",
        client_id="orig-client-id",
        client_secret=auth_sdk.SecretValue("orig-secret-value-0123456789"),
        redirect_uri="https://app.lybkov.ru/callback",
    )
    orig_redis = auth_sdk.RedisSessionStore(REAL_REDIS_URL, config=orig_cfg)
    now = utcnow()
    orig_sess_id = f"orig-sess-{uuid4().hex[:8]}"
    orig_redis.create(
        auth_sdk.LocalSession(
            id=orig_sess_id,
            csrf_token="orig-csrf",
            user=auth_sdk.UserContext(
                subject="550e8400-e29b-41d4-a716-446655440000",
                session_id="orig-sid",
                session_expires_at=now + timedelta(hours=1),
            ),
            tokens=auth_sdk.OAuthTokens(
                access_token="orig-at",
                token_type="Bearer",
                expires_in=300,
                refresh_token=f"orig-rt-{uuid4().hex}",
            ),
            created_at=now,
            expires_at=now + timedelta(hours=1),
        )
    )
    orig_redis.close()

    # 2. Migrate credentials and sessions to lybkov-auth 0.2.0
    new_reg_path = tmp_path / "lybkov_creds.json"
    cred_res = migrate_credentials_file(orig_reg_path, new_reg_path, encryption_key=b"f" * 32)
    assert cred_res.status == "migrated"
    assert cred_res.client_id == "orig-client-id"

    new_cfg = AuthConfig(
        issuer="https://auth.lybkov.ru",
        application_slug="orig-app",
        client_id="orig-client-id",
        client_secret=SecretValue("orig-secret-value-0123456789"),
        redirect_uri="https://app.lybkov.ru/callback",
    )
    sess_res = migrate_redis_sessions(
        REAL_REDIS_URL,
        source_config=new_cfg,
        source_prefix="auth_sdk",
        target_prefix="lybkov_auth:v1",
    )
    assert sess_res.migrated_sessions >= 1

    # 3. Verify migrated credentials & session in new SDK + restart persistence
    with AuthClient(
        new_cfg,
        credentials_store=FileCredentialsStore(new_reg_path, encryption_key=b"f" * 32),
        session_store=RedisSessionStore(REAL_REDIS_URL, config=new_cfg),
    ) as client1:
        assert client1.credentials.verify() is True
        loaded_sess = client1.sessions.get_session(orig_sess_id)
        assert loaded_sess.user.subject == "550e8400-e29b-41d4-a716-446655440000"

    # Idempotent repeat migration (R29)
    cred_res2 = migrate_credentials_file(orig_reg_path, new_reg_path, encryption_key=b"f" * 32)
    assert cred_res2.status == "already_migrated"


@pytest.mark.integration
def test_fastapi_adapter_with_real_auth_m4_1_i01_i04_i05() -> None:
    if not REAL_AUTH_ISSUER or not REAL_CLIENT_ID or not REAL_CLIENT_SECRET:
        pytest.skip("Real Auth M4.1 server env not configured")

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from lybkov_auth.adapters.fastapi import FastAPIAuth

    cfg = AuthConfig(
        issuer=REAL_AUTH_ISSUER,
        application_slug="m6-fastapi-real",
        application_name="M6 FastAPI Real",
        application_url="http://localhost:18000",
        application_version="0.2.0",
        client_id=REAL_CLIENT_ID,
        client_secret=SecretValue(REAL_CLIENT_SECRET),
        redirect_uri="http://localhost:18000/callback",
        verify_tls=False,
        cookie_secure=False,
        allow_private_network=True,
        diagnostics_enabled=False,
    )
    app = FastAPI()
    auth = FastAPIAuth(cfg)
    auth.install(app)

    with TestClient(app) as client:
        assert client.get("/auth/registration/status").json()["status"] == "ready"
        assert client.get("/auth/data-deletion/status").json()["contract_version"] == "1.0"
        assert client.get("/auth/session").status_code == 401
        login = client.get("/auth/login", follow_redirects=False)
        assert login.status_code == 302
        assert REAL_AUTH_ISSUER in login.headers["location"]
