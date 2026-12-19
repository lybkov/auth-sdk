"""M6.3.1 Real Auth integration tests: FIX-05 (all storages crash recovery) & FIX-07 (adapters)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest

from lybkov_auth import (
    AuthClient,
    AuthConfig,
    FileSessionStore,
    InMemorySessionStore,
    LocalSession,
    OAuthTokens,
    PostgreSQLStorage,
    RedisSessionStore,
    SecretValue,
    UserContext,
)
from lybkov_auth.models.common import utcnow
from lybkov_auth.storage import SQLAlchemyStorage, SQLiteStorage, build_sqlalchemy_metadata

REAL_AUTH_ISSUER = os.getenv("LYBKOV_REAL_AUTH_URL", os.getenv("LYBKOV_TEST_ISSUER", ""))
REAL_REDIS_URL = os.getenv("LYBKOV_TEST_REDIS_URL", "")
REAL_POSTGRES_DSN = os.getenv("LYBKOV_TEST_POSTGRES_DSN", "")
REAL_CLIENT_ID = os.getenv("LYBKOV_TEST_CLIENT_ID", "")
REAL_CLIENT_SECRET = os.getenv("LYBKOV_TEST_CLIENT_SECRET", "")
REAL_ACCESS_TOKEN = os.getenv("LYBKOV_TEST_ACCESS_TOKEN", "")
REAL_REFRESH_TOKEN_STORAGES = os.getenv("LYBKOV_TEST_REFRESH_TOKEN_STORAGES", "")
REAL_REFRESH_TOKEN_ADAPTERS = os.getenv("LYBKOV_TEST_REFRESH_TOKEN_ADAPTERS", "")
REAL_USER_ID = os.getenv("LYBKOV_TEST_USER_ID", "")
REAL_APP_SESSION_ID = os.getenv("LYBKOV_TEST_APP_SESSION_ID", "")
_RAW_JWK = os.getenv("LYBKOV_TEST_INSTANCE_PRIVATE_JWK", "")
REAL_INSTANCE_PRIVATE_JWK: dict[str, Any] | None = json.loads(_RAW_JWK) if _RAW_JWK else None

_REQUIRES_REAL_AUTH = pytest.mark.skipif(
    not (
        REAL_AUTH_ISSUER
        and REAL_CLIENT_ID
        and REAL_CLIENT_SECRET
        and REAL_REFRESH_TOKEN_STORAGES
        and REAL_REFRESH_TOKEN_ADAPTERS
        and REAL_INSTANCE_PRIVATE_JWK
        and REAL_REDIS_URL
        and REAL_POSTGRES_DSN
    ),
    reason="Real Auth M6.3.1 full storage/adapter integration env vars not set",
)


def _cfg(*, timeout: float = 1.5) -> AuthConfig:
    return AuthConfig(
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
        timeout=timeout,
        refresh_lock_ttl_seconds=max(timeout + 0.3, 1.0),
        refresh_lock_wait_seconds=4.0,
    )


def _make_expired_session(sess_id: str, refresh_token: str) -> LocalSession:
    now = utcnow()
    return LocalSession(
        id=sess_id,
        csrf_token=f"csrf-{sess_id}",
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
            refresh_token=refresh_token,
            obtained_at=now - timedelta(minutes=10),
        ),
        created_at=now - timedelta(minutes=10),
        expires_at=now + timedelta(hours=1),
        version=1,
        token_generation=1,
    )


def _run_subprocess_crash(store_setup_py: str, sess_id: str) -> None:
    worker = f"""
import os
from lybkov_auth import AuthClient, AuthConfig, SecretValue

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
{store_setup_py}
with AuthClient(cfg, session_store=st) as auth:
    orig_refresh = auth.oauth.refresh_tokens
    def refresh_then_crash(*args, **kwargs):
        orig_refresh(*args, **kwargs)
        os._exit(1)
    auth.oauth.refresh_tokens = refresh_then_crash
    auth.sessions.authenticate({sess_id!r})
"""
    p1 = subprocess.run([sys.executable, "-c", worker], capture_output=True, text=True)  # noqa: S603
    assert p1.returncode != 0
    time.sleep(0.95)


def _verify_recover_and_next_rotate(store: Any, sess_id: str, old_rt: str) -> str:
    """Recover crashed operation, verify Access Validation, then perform next normal rotation."""
    cfg = _cfg(timeout=1.5)
    with AuthClient(cfg, session_store=store) as auth:
        recovered, decision = auth.sessions.authenticate(sess_id)
        assert decision.allowed is True
        assert recovered.token_generation == 2
        rt_recovered = recovered.tokens.refresh_token
        assert rt_recovered is not None and rt_recovered != old_rt

        # Force access expiration locally and perform next штатная ротация
        expired_next = LocalSession(
            id=recovered.id,
            csrf_token=recovered.csrf_token,
            user=recovered.user,
            tokens=OAuthTokens(
                access_token=recovered.tokens.access_token,
                token_type=recovered.tokens.token_type,
                expires_in=1,
                refresh_token=rt_recovered,
                obtained_at=utcnow() - timedelta(minutes=10),
            ),
            created_at=recovered.created_at,
            expires_at=recovered.expires_at,
            version=recovered.version + 1,
            token_generation=recovered.token_generation,
        )
        store.delete(recovered.id)
        store.create(expired_next)
        rotated, decision2 = auth.sessions.authenticate(sess_id)
        assert decision2.allowed is True
        assert rotated.token_generation == 3
        assert rotated.tokens.refresh_token is not None
        assert rotated.tokens.refresh_token != rt_recovered
        return rotated.tokens.refresh_token


@_REQUIRES_REAL_AUTH
@pytest.mark.asyncio
async def test_fix05_all_production_storages_real_crash_recovery(tmp_path: Path) -> None:
    """FIX-05: Real crash recovery against live Auth across ALL production storage backends."""
    import sqlalchemy as sa
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.orm import sessionmaker

    from lybkov_auth.async_client import AsyncAuthClient
    from lybkov_auth.storage import (
        AsyncPostgreSQLStorage,
        AsyncSQLAlchemyStorage,
    )

    current_rt = REAL_REFRESH_TOKEN_STORAGES

    # 1. FileSessionStore
    file_path = tmp_path / "file_sessions.json"
    file_store = FileSessionStore(file_path, encryption_key=b"f" * 32)
    s_file = _make_expired_session(f"m631-file-{uuid4().hex[:8]}", current_rt)
    file_store.create(s_file)
    _run_subprocess_crash(
        f"from lybkov_auth import FileSessionStore\n"
        f"st = FileSessionStore({str(file_path)!r}, encryption_key=b'f' * 32)",
        s_file.id,
    )
    current_rt = _verify_recover_and_next_rotate(file_store, s_file.id, current_rt)

    # 2. RedisSessionStore (real crash recovery, NOT just instantiation!)
    r_ns = f"m631r:{uuid4().hex[:8]}:"
    redis_store = RedisSessionStore(
        REAL_REDIS_URL, namespace=r_ns, config=_cfg(), encryption_key=b"r" * 32
    )
    s_redis = _make_expired_session(f"m631-redis-{uuid4().hex[:8]}", current_rt)
    redis_store.create(s_redis)
    _run_subprocess_crash(
        f"from lybkov_auth import RedisSessionStore\n"
        f"st = RedisSessionStore({REAL_REDIS_URL!r}, namespace={r_ns!r}, "
        "config=cfg, encryption_key=b'r' * 32)",
        s_redis.id,
    )
    current_rt = _verify_recover_and_next_rotate(redis_store, s_redis.id, current_rt)

    # 3. PostgreSQLStorage (Sync)
    pg_ns = f"m631pg_{uuid4().hex[:8]}"
    pg_store = PostgreSQLStorage(REAL_POSTGRES_DSN, namespace=pg_ns, encryption_key=b"p" * 32)
    pg_store.migrate()
    try:
        s_pg = _make_expired_session(f"m631-pg-{uuid4().hex[:8]}", current_rt)
        pg_store.create(s_pg)
        _run_subprocess_crash(
            f"from lybkov_auth import PostgreSQLStorage\n"
            f"st = PostgreSQLStorage({REAL_POSTGRES_DSN!r}, namespace={pg_ns!r}, "
            "encryption_key=b'p' * 32)",
            s_pg.id,
        )
        current_rt = _verify_recover_and_next_rotate(pg_store, s_pg.id, current_rt)
    finally:
        pg_store.close()

    # 4. SQLiteStorage
    sqlite_path = tmp_path / "sqlite_sessions.db"
    sqlite_store = SQLiteStorage(sqlite_path, encryption_key=b"q" * 32)
    s_sqlite = _make_expired_session(f"m631-sq-{uuid4().hex[:8]}", current_rt)
    sqlite_store.create(s_sqlite)
    _run_subprocess_crash(
        f"from lybkov_auth.storage import SQLiteStorage\n"
        f"st = SQLiteStorage({str(sqlite_path)!r}, encryption_key=b'q' * 32)",
        s_sqlite.id,
    )
    current_rt = _verify_recover_and_next_rotate(sqlite_store, s_sqlite.id, current_rt)

    # 5. SQLAlchemyStorage (Sync, file-backed SQLite)
    sa_db = tmp_path / "sa_sync.db"
    sa_url = f"sqlite:///{sa_db}"
    meta, _ = build_sqlalchemy_metadata()
    eng_sync = sa.create_engine(sa_url)
    meta.create_all(eng_sync)
    sa_store = SQLAlchemyStorage(sessionmaker(bind=eng_sync))
    s_sa = _make_expired_session(f"m631-sa-{uuid4().hex[:8]}", current_rt)
    sa_store.create(s_sa)
    _run_subprocess_crash(
        f"import sqlalchemy as sa\n"
        f"from sqlalchemy.orm import sessionmaker\n"
        f"from lybkov_auth.storage import SQLAlchemyStorage\n"
        f"st = SQLAlchemyStorage(sessionmaker(bind=sa.create_engine({sa_url!r})))",
        s_sa.id,
    )
    current_rt = _verify_recover_and_next_rotate(sa_store, s_sa.id, current_rt)
    eng_sync.dispose()

    # 6. AsyncPostgreSQLStorage (Async)
    apg_ns = f"m631apg_{uuid4().hex[:8]}"
    apg_store = AsyncPostgreSQLStorage(
        REAL_POSTGRES_DSN, namespace=apg_ns, encryption_key=b"a" * 32
    )
    await apg_store.migrate()
    try:
        s_apg = _make_expired_session(f"m631-apg-{uuid4().hex[:8]}", current_rt)
        await apg_store.create(s_apg)
        async_crash = f"""
import asyncio, os
from lybkov_auth import AuthConfig, SecretValue
from lybkov_auth.async_client import AsyncAuthClient
from lybkov_auth.storage import AsyncPostgreSQLStorage

async def run():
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
    st = AsyncPostgreSQLStorage(
        {REAL_POSTGRES_DSN!r}, namespace={apg_ns!r}, encryption_key=b"a" * 32
    )
    async with AsyncAuthClient(cfg, session_store=st) as auth:
        orig_refresh = auth.oauth.refresh_tokens
        async def refresh_then_crash(*args, **kwargs):
            await orig_refresh(*args, **kwargs)
            os._exit(1)
        auth.oauth.refresh_tokens = refresh_then_crash
        await auth.sessions.authenticate({s_apg.id!r})

asyncio.run(run())
"""
        p_apg = subprocess.run([sys.executable, "-c", async_crash], capture_output=True, text=True)  # noqa: S603
        assert p_apg.returncode != 0
        time.sleep(0.95)
        async with AsyncAuthClient(_cfg(timeout=1.5), session_store=apg_store) as auth:
            rec, dec = await auth.sessions.authenticate(s_apg.id)
            assert dec.allowed is True
            assert rec.token_generation == 2
            assert rec.tokens.refresh_token is not None and rec.tokens.refresh_token != current_rt
            current_rt = rec.tokens.refresh_token
    finally:
        await apg_store.aclose()

    # 7. AsyncSQLAlchemyStorage (Async, file-backed sqlite+aiosqlite)
    asa_db = tmp_path / "sa_async.db"
    asa_url = f"sqlite+aiosqlite:///{asa_db}"
    asa_eng = create_async_engine(asa_url)
    async with asa_eng.begin() as conn:
        await conn.run_sync(meta.create_all)
    asa_store = AsyncSQLAlchemyStorage(async_sessionmaker(asa_eng, expire_on_commit=False))
    s_asa = _make_expired_session(f"m631-asa-{uuid4().hex[:8]}", current_rt)
    await asa_store.create(s_asa)
    asa_crash = f"""
import asyncio, os
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from lybkov_auth import AuthConfig, SecretValue
from lybkov_auth.async_client import AsyncAuthClient
from lybkov_auth.storage import AsyncSQLAlchemyStorage

async def run():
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
    eng = create_async_engine({asa_url!r})
    st = AsyncSQLAlchemyStorage(async_sessionmaker(eng, expire_on_commit=False))
    async with AsyncAuthClient(cfg, session_store=st) as auth:
        orig_refresh = auth.oauth.refresh_tokens
        async def refresh_then_crash(*args, **kwargs):
            await orig_refresh(*args, **kwargs)
            os._exit(1)
        auth.oauth.refresh_tokens = refresh_then_crash
        await auth.sessions.authenticate({s_asa.id!r})

asyncio.run(run())
"""
    p_asa = subprocess.run([sys.executable, "-c", asa_crash], capture_output=True, text=True)  # noqa: S603
    assert p_asa.returncode != 0
    time.sleep(0.95)
    async with AsyncAuthClient(_cfg(timeout=1.5), session_store=asa_store) as auth:
        rec, dec = await auth.sessions.authenticate(s_asa.id)
        assert dec.allowed is True
        assert rec.token_generation == 2
        assert rec.tokens.refresh_token is not None and rec.tokens.refresh_token != current_rt
        current_rt = rec.tokens.refresh_token
    await asa_eng.dispose()

    # 8. DjangoORMStorage (file-backed SQLite via subprocess so both processes share DB)
    dj_db = tmp_path / "django_orm.sqlite3"
    dj_setup = (
        f"import django\n"
        f"from django.conf import settings as dj_settings\n"
        f"if not dj_settings.configured:\n"
        f"    dj_settings.configure(\n"
        f"        SECRET_KEY=''.join(['m631', '-dj-', 'test']),\n"
        f"        INSTALLED_APPS=['django.contrib.auth','django.contrib.contenttypes',"
        f"'lybkov_auth.adapters.django'],\n"
        f"        DATABASES={{'default': {{'ENGINE':'django.db.backends.sqlite3',"
        f"'NAME':{str(dj_db)!r}}}}},\n"
        f"    )\n"
        f"    django.setup()\n"
        f"from lybkov_auth import SecretValue\n"
        f"from lybkov_auth.storage import DjangoORMStorage\n"
        f"st = DjangoORMStorage(using='default', encryption_key=SecretValue('dj-m631-key'))\n"
    )
    dj_init = (
        dj_setup
        + "from django.core.management import call_command\n"
        + "call_command('migrate', verbosity=0)\n"
    )
    p_dj_init = subprocess.run([sys.executable, "-c", dj_init], capture_output=True, text=True)  # noqa: S603
    assert p_dj_init.returncode == 0, p_dj_init.stderr
    s_dj_id = f"m631-dj-{uuid4().hex[:8]}"
    dj_seed_and_crash = f"""
import os
from datetime import timedelta
from lybkov_auth import AuthClient, AuthConfig, LocalSession, OAuthTokens, SecretValue, UserContext
from lybkov_auth.models.common import utcnow
{dj_setup}
now = utcnow()
sess = LocalSession(
    id={s_dj_id!r},
    csrf_token='csrf-dj',
    user=UserContext(
        subject={REAL_USER_ID!r},
        issuer={REAL_AUTH_ISSUER!r},
        client_id={REAL_CLIENT_ID!r},
        session_id={REAL_APP_SESSION_ID!r},
        session_expires_at=now + timedelta(hours=1),
    ),
    tokens=OAuthTokens(
        access_token={REAL_ACCESS_TOKEN!r},
        token_type='Bearer',
        expires_in=1,
        refresh_token={current_rt!r},
        obtained_at=now - timedelta(minutes=10),
    ),
    created_at=now - timedelta(minutes=10),
    expires_at=now + timedelta(hours=1),
    version=1,
    token_generation=1,
)
st.create(sess)
cfg = AuthConfig(
    issuer={REAL_AUTH_ISSUER!r},
    client_id={REAL_CLIENT_ID!r},
    client_secret=SecretValue({REAL_CLIENT_SECRET!r}),
    instance_private_jwk={REAL_INSTANCE_PRIVATE_JWK!r},
    redirect_uri='http://127.0.0.1:18000/callback',
    scopes=('openid', 'profile', 'email', 'offline_access'),
    verify_tls=False,
    cookie_secure=False,
    allow_private_network=True,
    diagnostics_enabled=False,
    timeout=0.5,
    refresh_lock_ttl_seconds=0.8,
    refresh_lock_wait_seconds=3.0,
)
with AuthClient(cfg, session_store=st) as auth:
    orig_refresh = auth.oauth.refresh_tokens
    def refresh_then_crash(*args, **kwargs):
        orig_refresh(*args, **kwargs)
        os._exit(1)
    auth.oauth.refresh_tokens = refresh_then_crash
    auth.sessions.authenticate({s_dj_id!r})
"""
    p_dj_crash = subprocess.run(  # noqa: S603
        [sys.executable, "-c", dj_seed_and_crash], capture_output=True, text=True
    )
    assert p_dj_crash.returncode != 0
    time.sleep(0.95)
    dj_recover = f"""
from lybkov_auth import AuthClient, AuthConfig, SecretValue
{dj_setup}
cfg = AuthConfig(
    issuer={REAL_AUTH_ISSUER!r},
    client_id={REAL_CLIENT_ID!r},
    client_secret=SecretValue({REAL_CLIENT_SECRET!r}),
    instance_private_jwk={REAL_INSTANCE_PRIVATE_JWK!r},
    redirect_uri='http://127.0.0.1:18000/callback',
    scopes=('openid', 'profile', 'email', 'offline_access'),
    verify_tls=False,
    cookie_secure=False,
    allow_private_network=True,
    diagnostics_enabled=False,
    timeout=1.5,
    refresh_lock_ttl_seconds=2.0,
    refresh_lock_wait_seconds=4.0,
)
with AuthClient(cfg, session_store=st) as auth:
    rec, dec = auth.sessions.authenticate({s_dj_id!r})
    assert dec.allowed is True
    assert rec.token_generation == 2
    assert rec.tokens.refresh_token is not None and rec.tokens.refresh_token != {current_rt!r}
    print(rec.tokens.refresh_token)
"""
    p_dj_rec = subprocess.run([sys.executable, "-c", dj_recover], capture_output=True, text=True)  # noqa: S603
    assert p_dj_rec.returncode == 0, p_dj_rec.stderr
    current_rt = p_dj_rec.stdout.strip().splitlines()[-1]

    # 9. Custom Storage working adapter (real crash recovery against live Auth)
    from tests.integration.custom_storage_example import CustomDirectorySessionStore

    custom_dir = tmp_path / "custom_store"
    custom_key = b"c" * 32
    custom_store = CustomDirectorySessionStore(custom_dir, encryption_key=custom_key)
    assert custom_store.supports_durable_refresh_recovery is True
    s_custom = _make_expired_session(f"m631-custom-{uuid4().hex[:8]}", current_rt)
    custom_store.create(s_custom)
    _run_subprocess_crash(
        f"from tests.integration.custom_storage_example import CustomDirectorySessionStore\n"
        f"st = CustomDirectorySessionStore({str(custom_dir)!r}, encryption_key={custom_key!r})",
        s_custom.id,
    )
    current_rt = _verify_recover_and_next_rotate(custom_store, s_custom.id, current_rt)

    # 10. InMemorySessionStore limitation confirmed
    mem = InMemorySessionStore()
    assert mem.supports_durable_refresh_recovery is False


@_REQUIRES_REAL_AUTH
@pytest.mark.asyncio
async def test_fix07_fastapi_django_drf_and_backward_compat_real_auth(tmp_path: Path) -> None:
    """FIX-07: Real Auth E2E across FastAPI, Django, DRF, and backward compatibility."""
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient

    from lybkov_auth.adapters.fastapi import FastAPIAuth
    from lybkov_auth.storage import AsyncPostgreSQLStorage

    cfg = _cfg(timeout=1.5)
    apg_ns = f"m631adp_{uuid4().hex[:8]}"
    store = AsyncPostgreSQLStorage(REAL_POSTGRES_DSN, namespace=apg_ns, encryption_key=b"a" * 32)
    await store.migrate()
    sess = _make_expired_session(f"m631-adp-{uuid4().hex[:8]}", REAL_REFRESH_TOKEN_ADAPTERS)
    await store.create(sess)

    # FastAPI real Auth E2E (Refresh Recovery + protected route)
    fapp = FastAPI()
    fauth = FastAPIAuth(cfg, session_store=store)

    @fapp.get("/protected")
    async def protected(user: Any = Depends(fauth.require_user)) -> dict[str, Any]:
        return {"subject": user.subject, "client_id": user.client_id}

    with TestClient(fapp) as tc:
        tc.cookies.set(cfg.cookie_name, sess.id)
        r = tc.get("/protected")
        assert r.status_code == 200
        assert r.json()["subject"] == REAL_USER_ID

    updated = await store.get(sess.id)
    assert updated is not None and updated.token_generation == 2
    assert updated.tokens.refresh_token is not None
    next_rt = updated.tokens.refresh_token
    await store.aclose()

    # Backward compatibility: client WITHOUT Ed25519 key against Auth M6.3.1 uses legacy refresh
    cfg_old_style = AuthConfig(
        issuer=REAL_AUTH_ISSUER,
        client_id=REAL_CLIENT_ID,
        client_secret=SecretValue(REAL_CLIENT_SECRET),
        instance_private_jwk=None,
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
    store_old = FileSessionStore(tmp_path / "legacy_compat.json", encryption_key=b"o" * 32)
    sess_old = _make_expired_session(f"m631-old-{uuid4().hex[:8]}", next_rt)
    store_old.create(sess_old)
    with AuthClient(cfg_old_style, session_store=store_old) as auth_old:
        assert auth_old.oauth.supports_refresh_recovery() is False
        rot_old, dec_old = auth_old.sessions.authenticate(sess_old.id)
        assert dec_old.allowed is True
        assert rot_old.tokens.refresh_token is not None
        assert rot_old.tokens.refresh_token != next_rt

    # Discovery metadata contract 1.4 / 1.0 check
    disc = httpx.get(f"{REAL_AUTH_ISSUER}/.well-known/openid-configuration", timeout=5.0).json()
    assert disc["auth_integration_contract_version"] == "1.6"
    assert disc["refresh_recovery_supported"] is True
    assert disc["refresh_recovery_version"] == "1.0"

    # Django & DRF real Auth E2E via subprocess (isolated Django settings)
    dj_e2e = f"""
import django
from django.conf import settings as dj_settings
dj_settings.configure(
    SECRET_KEY='m631-drf-e2e',
    INSTALLED_APPS=['django.contrib.auth','django.contrib.contenttypes','rest_framework'],
    DATABASES={{'default': {{'ENGINE': 'django.db.backends.sqlite3', 'NAME': ':memory:'}}}},
    LYBKOV_AUTH={{
        'ISSUER': {REAL_AUTH_ISSUER!r},
        'CLIENT_ID': {REAL_CLIENT_ID!r},
        'CLIENT_SECRET': {REAL_CLIENT_SECRET!r},
        'REDIRECT_URI': 'http://127.0.0.1:18000/callback',
        'VERIFY_TLS': False,
        'COOKIE_SECURE': False,
        'ALLOW_PRIVATE_NETWORK': True,
        'DIAGNOSTICS_ENABLED': False,
    }},
)
django.setup()
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.response import Response
from rest_framework.test import APIRequestFactory
from lybkov_auth.adapters.drf import AuthAuthentication, HasAuthPermission, IsAuthAuthenticated

@api_view(['GET'])
@authentication_classes([AuthAuthentication])
@permission_classes([IsAuthAuthenticated])
def me(request):
    return Response({{'sub': request.auth_user.subject}})

@api_view(['GET'])
@authentication_classes([AuthAuthentication])
@permission_classes([IsAuthAuthenticated, HasAuthPermission])
def admin_only(request):
    return Response({{'ok': True}})

admin_only.view_class.auth_permission = 'admin.write'
factory = APIRequestFactory()
r_ok = me(factory.get('/api/me', HTTP_AUTHORIZATION=f'Bearer {REAL_ACCESS_TOKEN}'))
assert r_ok.status_code == 200 and r_ok.data['sub'] == {REAL_USER_ID!r}
r_forb = admin_only(factory.get('/api/admin', HTTP_AUTHORIZATION=f'Bearer {REAL_ACCESS_TOKEN}'))
assert r_forb.status_code == 403
print('DJANGO_DRF_REAL_AUTH_OK')
"""
    p_dj_e2e = subprocess.run([sys.executable, "-c", dj_e2e], capture_output=True, text=True)  # noqa: S603
    assert p_dj_e2e.returncode == 0, p_dj_e2e.stderr
    assert "DJANGO_DRF_REAL_AUTH_OK" in p_dj_e2e.stdout
