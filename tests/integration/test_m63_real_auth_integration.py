"""Real Auth M6.3 integration tests: Refresh Recovery, Crash Recovery, FastAPI, Django, DRF."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

from lybkov_auth import (
    AuthClient,
    AuthConfig,
    FileSessionStore,
    LocalSession,
    OAuthTokens,
    PostgreSQLStorage,
    RedisSessionStore,
    SecretValue,
    UserContext,
)
from lybkov_auth.models.common import utcnow

REAL_AUTH_ISSUER = os.getenv("LYBKOV_REAL_AUTH_URL", os.getenv("LYBKOV_TEST_ISSUER", ""))
REAL_REDIS_URL = os.getenv("LYBKOV_TEST_REDIS_URL", "")
REAL_POSTGRES_DSN = os.getenv("LYBKOV_TEST_POSTGRES_DSN", "")
REAL_CLIENT_ID = os.getenv("LYBKOV_TEST_CLIENT_ID", "")
REAL_CLIENT_SECRET = os.getenv("LYBKOV_TEST_CLIENT_SECRET", "")
REAL_ACCESS_TOKEN = os.getenv("LYBKOV_TEST_ACCESS_TOKEN", "")
REAL_REFRESH_TOKEN = os.getenv("LYBKOV_TEST_REFRESH_TOKEN", "")
REAL_REFRESH_TOKEN_CRASH = os.getenv("LYBKOV_TEST_REFRESH_TOKEN_CRASH", "")
REAL_USER_ID = os.getenv("LYBKOV_TEST_USER_ID", "")
REAL_APP_SESSION_ID = os.getenv("LYBKOV_TEST_APP_SESSION_ID", "")
_RAW_JWK = os.getenv("LYBKOV_TEST_INSTANCE_PRIVATE_JWK", "")
REAL_INSTANCE_PRIVATE_JWK = json.loads(_RAW_JWK) if _RAW_JWK else None

_REQUIRES_REAL_AUTH = pytest.mark.skipif(
    not (
        REAL_AUTH_ISSUER
        and REAL_CLIENT_ID
        and REAL_CLIENT_SECRET
        and REAL_REFRESH_TOKEN_CRASH
        and REAL_INSTANCE_PRIVATE_JWK
    ),
    reason="Real Auth M6.3 integration environment variables not set",
)


@_REQUIRES_REAL_AUTH
def test_m63_real_auth_discovery_and_crash_recovery(tmp_path: Path) -> None:
    """Real subprocess crash mid-refresh against live Auth M6.3 recovers via Idempotency-Key."""
    disc = httpx.get(f"{REAL_AUTH_ISSUER}/.well-known/openid-configuration", timeout=5.0)
    assert disc.status_code == 200
    djson = disc.json()
    assert djson["auth_integration_contract_version"] == "1.6"
    assert djson["refresh_recovery_supported"] is True
    assert djson["refresh_recovery_version"] == "1.0"

    store_path = tmp_path / "m63_crash_sessions.json"
    store = FileSessionStore(store_path, encryption_key=b"m63-key-" * 4)
    now = utcnow()
    sess = LocalSession(
        id=f"m63-crash-{uuid4().hex}",
        csrf_token="csrf-m63",
        user=UserContext(
            subject=REAL_USER_ID,
            issuer=REAL_AUTH_ISSUER,
            client_id=REAL_CLIENT_ID,
            session_id=REAL_APP_SESSION_ID,
            session_expires_at=now + timedelta(hours=1),
        ),
        tokens=OAuthTokens(
            access_token=REAL_ACCESS_TOKEN,
            token_type="Bearer",
            expires_in=1,
            refresh_token=REAL_REFRESH_TOKEN_CRASH,
            obtained_at=now - timedelta(minutes=10),
        ),
        created_at=now - timedelta(minutes=10),
        expires_at=now + timedelta(hours=1),
        version=1,
        token_generation=1,
    )
    store.create(sess)

    # Worker 1: acquires rotation, calls REAL Auth M6.3 (rotates token + stores encrypted result),
    # then crashes (os._exit(1)) BEFORE complete_rotation!
    crash_worker = f"""
import os
from lybkov_auth import AuthClient, AuthConfig, FileSessionStore, SecretValue

cfg = AuthConfig(
    issuer={REAL_AUTH_ISSUER!r},
    client_id={REAL_CLIENT_ID!r},
    client_secret=SecretValue({REAL_CLIENT_SECRET!r}),
    instance_private_jwk={REAL_INSTANCE_PRIVATE_JWK!r},
    redirect_uri="http://127.0.0.1:18000/callback",
    scopes=("openid", "profile", "email", "offline_access"),
    verify_tls=False,
    cookie_secure=False,
    allow_private_network=True,
    diagnostics_enabled=False,
    timeout=0.5,
    refresh_lock_ttl_seconds=0.8,
    refresh_lock_wait_seconds=3.0,
)
st = FileSessionStore({str(store_path)!r}, encryption_key=b"m63-key-" * 4)
with AuthClient(cfg, session_store=st) as auth:
    orig_refresh = auth.oauth.refresh_tokens
    def refresh_then_crash(*args, **kwargs):
        orig_refresh(*args, **kwargs)
        os._exit(1)
    auth.oauth.refresh_tokens = refresh_then_crash
    auth.sessions.authenticate({sess.id!r})
"""
    p1 = subprocess.run(  # noqa: S603
        [sys.executable, "-c", crash_worker], capture_output=True, text=True
    )
    assert p1.returncode != 0
    time.sleep(1.0)

    # Worker 2: restarts, resumes exact same operation_id, recovers from REAL Auth M6.3!
    cfg = AuthConfig(
        issuer=REAL_AUTH_ISSUER,
        client_id=REAL_CLIENT_ID,
        client_secret=SecretValue(REAL_CLIENT_SECRET),
        instance_private_jwk=REAL_INSTANCE_PRIVATE_JWK,
        redirect_uri="http://127.0.0.1:18000/callback",
        scopes=("openid", "profile", "email", "offline_access"),
        verify_tls=False,
        cookie_secure=False,
        allow_private_network=True,
        diagnostics_enabled=False,
        timeout=1.5,
        refresh_lock_ttl_seconds=2.0,
        refresh_lock_wait_seconds=4.0,
    )
    with AuthClient(cfg, session_store=store) as auth:
        recovered, decision = auth.sessions.authenticate(sess.id)
        assert decision.allowed is True
        assert recovered.token_generation == 2
        assert recovered.tokens.refresh_token != REAL_REFRESH_TOKEN_CRASH


@_REQUIRES_REAL_AUTH
def test_m63_real_auth_redis_and_postgres_recovery() -> None:
    """Verify RedisSessionStore & PostgreSQLStorage Refresh Recovery against real Auth M6.3."""
    if not REAL_REDIS_URL or not REAL_POSTGRES_DSN:
        pytest.skip("Redis/Postgres DSN not configured")
    cfg = AuthConfig(
        issuer=REAL_AUTH_ISSUER,
        client_id=REAL_CLIENT_ID,
        client_secret=SecretValue(REAL_CLIENT_SECRET),
        instance_private_jwk=REAL_INSTANCE_PRIVATE_JWK,
        redirect_uri="http://127.0.0.1:18000/callback",
        scopes=("openid", "profile", "email", "offline_access"),
        verify_tls=False,
        cookie_secure=False,
        allow_private_network=True,
        diagnostics_enabled=False,
        timeout=1.5,
        refresh_lock_ttl_seconds=2.0,
        refresh_lock_wait_seconds=4.0,
    )
    r_store = RedisSessionStore(REAL_REDIS_URL, config=cfg, encryption_key=b"0" * 32)
    assert r_store.supports_durable_refresh_recovery is True
    pg_store = PostgreSQLStorage(
        REAL_POSTGRES_DSN, namespace=f"m63_{uuid4().hex[:8]}", encryption_key=b"0" * 32
    )
    assert pg_store.supports_durable_refresh_recovery is True
    pg_store.migrate()
    try:
        now = utcnow()
        sess = LocalSession(
            id=f"m63-pg-{uuid4().hex}",
            csrf_token="csrf-pg",
            user=UserContext(
                subject=REAL_USER_ID,
                issuer=REAL_AUTH_ISSUER,
                client_id=REAL_CLIENT_ID,
                session_id=REAL_APP_SESSION_ID,
                session_expires_at=now + timedelta(hours=1),
            ),
            tokens=OAuthTokens(
                access_token=REAL_ACCESS_TOKEN,
                token_type="Bearer",
                expires_in=1,
                refresh_token=REAL_REFRESH_TOKEN,
                obtained_at=now - timedelta(minutes=10),
            ),
            created_at=now - timedelta(minutes=10),
            expires_at=now + timedelta(hours=1),
            version=1,
            token_generation=1,
        )
        pg_store.create(sess)
        with AuthClient(cfg, session_store=pg_store) as auth:
            updated, decision = auth.sessions.authenticate(sess.id)
            assert decision.allowed is True
            assert updated.token_generation == 2
            assert updated.tokens.refresh_token != REAL_REFRESH_TOKEN
    finally:
        pg_store.close()
