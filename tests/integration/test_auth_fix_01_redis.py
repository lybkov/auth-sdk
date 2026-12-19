from __future__ import annotations

import asyncio
import datetime as dt
import logging
import multiprocessing as mp
import os
import time

import httpx
import pytest

from lybkov_auth import (
    AsyncAuthClient,
    AuthConfig,
    ClientConfigurationError,
    SecretValue,
    generate_instance_keypair,
)
from lybkov_auth.models.session import OAuthTokens, UserContext
from lybkov_auth.storage.redis import AsyncRedisSessionStore, RedisSessionStore

REDIS_URL = os.environ.get("TEST_REDIS_URL", "redis://localhost:6379/15")


def _redis_available() -> bool:
    try:
        store = RedisSessionStore(REDIS_URL, encryption_key=b"0" * 32, namespace="probe")
        store._client.execute("PING")
        store.close()
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not _redis_available(), reason="Redis not available on localhost:6379"
)


def _make_config(jwk: dict[str, object] | None = None, **overrides: object) -> AuthConfig:
    defaults: dict[str, object] = {
        "issuer": "https://auth.lybkov.ru",
        "client_id": "app_test",
        "client_secret": SecretValue("super_secret_value"),
        "redirect_uri": "https://my.lybkov.ru/auth/callback",
        "local_session_ttl_seconds": 30 * 86400,
        "instance_private_jwk": jwk,
        "refresh_recovery_enabled": True,
    }
    defaults.update(overrides)
    return AuthConfig(**defaults)  # type: ignore[arg-type]


def _multiprocess_worker(
    redis_url: str,
    namespace: str,
    session_id: str,
    jwk: dict[str, object],
    queue: mp.Queue[tuple[str, str]],
) -> None:
    cfg = _make_config(jwk=jwk)
    store = RedisSessionStore(redis_url, config=cfg, namespace=namespace, encryption_key=b"0" * 32)
    # A second call to the local token transport would fail with invalid_grant.
    calls = {"token": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": "https://auth.lybkov.ru",
                    "authorization_endpoint": "https://auth.lybkov.ru/oauth/authorize",
                    "token_endpoint": "https://auth.lybkov.ru/oauth/token",
                    "jwks_uri": "https://auth.lybkov.ru/.well-known/jwks.json",
                    "auth_integration_contract_version": "1.6",
                    "auth_refresh_recovery_contract_version": "1.0",
                    "refresh_recovery_supported": True,
                    "refresh_recovery_version": "1.0",
                },
            )
        if req.url.path == "/oauth/token":
            calls["token"] += 1
            time.sleep(0.15)
            return httpx.Response(
                200,
                json={
                    "access_token": f"at-proc-{os.getpid()}",
                    "token_type": "Bearer",
                    "expires_in": 300,
                    "refresh_token": f"rt-proc-{os.getpid()}",
                },
            )
        if req.url.path == "/api/v1/access/validate":
            return httpx.Response(
                200,
                json={
                    "active": True,
                    "allowed": True,
                    "sub": "u1",
                    "token_type": "access_token",
                    "expires_at": (dt.datetime.now(dt.UTC) + dt.timedelta(minutes=5)).isoformat(),
                    "session_id": "11111111-1111-1111-1111-111111111111",
                    "session_expires_at": (
                        dt.datetime.now(dt.UTC) + dt.timedelta(days=14)
                    ).isoformat(),
                },
            )
        return httpx.Response(404)

    from lybkov_auth import AuthClient

    client = AuthClient(cfg, session_store=store, transport=httpx.MockTransport(handler))
    try:
        sess, _ = client.sessions.authenticate(session_id)
        queue.put(("ok", sess.tokens.access_token))
    except Exception as exc:
        queue.put(("err", f"{type(exc).__name__}:{exc}"))
    finally:
        client.close()
        store.close()


@pytest.mark.asyncio
async def test_t02_t03_t04_t05_t06_t07_ttl_and_auto_refresh_after_300s_and_idle() -> None:
    priv_jwk, _ = generate_instance_keypair()
    cfg = _make_config(jwk=priv_jwk)
    store = AsyncRedisSessionStore(
        REDIS_URL, config=cfg, namespace="t-ttl", encryption_key=b"0" * 32
    )
    await store._client.execute("FLUSHDB")

    token_calls = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal token_calls
        if req.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": "https://auth.lybkov.ru",
                    "authorization_endpoint": "https://auth.lybkov.ru/oauth/authorize",
                    "token_endpoint": "https://auth.lybkov.ru/oauth/token",
                    "jwks_uri": "https://auth.lybkov.ru/.well-known/jwks.json",
                    "auth_integration_contract_version": "1.6",
                    "auth_refresh_recovery_contract_version": "1.0",
                    "refresh_recovery_supported": True,
                    "refresh_recovery_version": "1.0",
                },
            )
        if req.url.path == "/oauth/token":
            token_calls += 1
            return httpx.Response(
                200,
                json={
                    "access_token": f"at-{token_calls + 1}",
                    "token_type": "Bearer",
                    "expires_in": 300,
                    "refresh_token": f"rt-{token_calls + 1}",
                },
            )
        if req.url.path == "/api/v1/access/validate":
            return httpx.Response(
                200,
                json={
                    "active": True,
                    "allowed": True,
                    "sub": "u1",
                    "token_type": "access_token",
                    "expires_at": (dt.datetime.now(dt.UTC) + dt.timedelta(minutes=5)).isoformat(),
                    "session_id": "11111111-1111-1111-1111-111111111111",
                    "session_expires_at": (
                        dt.datetime.now(dt.UTC) + dt.timedelta(days=14)
                    ).isoformat(),
                },
            )
        return httpx.Response(404)

    client = AsyncAuthClient(cfg, session_store=store, transport=httpx.MockTransport(handler))
    try:
        now = dt.datetime.now(dt.UTC)
        user = UserContext(
            issuer="https://auth.lybkov.ru",
            subject="u1",
            session_id="11111111-1111-1111-1111-111111111111",
            session_expires_at=now + dt.timedelta(days=14),
        )
        # Simulate 300s production access token TTL expired after 6m / 30m / 24h idle
        for idle_delta in (
            dt.timedelta(seconds=301),
            dt.timedelta(minutes=6),
            dt.timedelta(minutes=30),
            dt.timedelta(hours=24),
        ):
            token_calls = 0
            tokens = OAuthTokens(
                access_token="at-1",
                token_type="Bearer",
                expires_in=300,
                refresh_token="rt-1",
                obtained_at=now - idle_delta,
            )
            sess = await client.sessions.create_session(tokens, user)
            sess_ttl = int(await store._client.execute("TTL", store._keys.sess(sess.id)))
            sid_ttl = int(
                await store._client.execute(
                    "TTL", store._keys.sid("11111111-1111-1111-1111-111111111111")
                )
            )
            assert abs(sess_ttl - sid_ttl) <= 2
            assert sess_ttl > 13 * 86400

            refreshed, _ = await client.sessions.authenticate(sess.id)
            assert token_calls == 1
            assert refreshed.tokens.access_token == "at-2"
            assert refreshed.token_generation == 2
            sess_ttl_after = int(await store._client.execute("TTL", store._keys.sess(sess.id)))
            assert sess_ttl_after > 13 * 86400
    finally:
        await store._client.execute("FLUSHDB")
        await client.aclose()
        await store.aclose()


@pytest.mark.asyncio
async def test_t11_t12_50_parallel_requests_single_rotation() -> None:
    priv_jwk, _ = generate_instance_keypair()
    cfg = _make_config(jwk=priv_jwk)
    store = AsyncRedisSessionStore(
        REDIS_URL, config=cfg, namespace="t-50", encryption_key=b"0" * 32
    )
    await store._client.execute("FLUSHDB")

    token_calls = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal token_calls
        if req.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": "https://auth.lybkov.ru",
                    "authorization_endpoint": "https://auth.lybkov.ru/oauth/authorize",
                    "token_endpoint": "https://auth.lybkov.ru/oauth/token",
                    "jwks_uri": "https://auth.lybkov.ru/.well-known/jwks.json",
                    "auth_integration_contract_version": "1.6",
                    "auth_refresh_recovery_contract_version": "1.0",
                    "refresh_recovery_supported": True,
                    "refresh_recovery_version": "1.0",
                },
            )
        if req.url.path == "/oauth/token":
            token_calls += 1
            return httpx.Response(
                200,
                json={
                    "access_token": "at-rotated",
                    "token_type": "Bearer",
                    "expires_in": 300,
                    "refresh_token": "rt-rotated",
                },
            )
        if req.url.path == "/api/v1/access/validate":
            return httpx.Response(
                200,
                json={
                    "active": True,
                    "allowed": True,
                    "sub": "u1",
                    "token_type": "access_token",
                    "expires_at": (dt.datetime.now(dt.UTC) + dt.timedelta(minutes=5)).isoformat(),
                    "session_id": "11111111-1111-1111-1111-111111111111",
                    "session_expires_at": (
                        dt.datetime.now(dt.UTC) + dt.timedelta(days=14)
                    ).isoformat(),
                },
            )
        return httpx.Response(404)

    client = AsyncAuthClient(cfg, session_store=store, transport=httpx.MockTransport(handler))
    try:
        now = dt.datetime.now(dt.UTC)
        user = UserContext(
            issuer="https://auth.lybkov.ru",
            subject="u1",
            session_id="11111111-1111-1111-1111-111111111111",
            session_expires_at=now + dt.timedelta(days=14),
        )
        tokens = OAuthTokens(
            access_token="at-old",
            token_type="Bearer",
            expires_in=300,
            refresh_token="rt-old",
            obtained_at=now - dt.timedelta(minutes=6),
        )
        sess = await client.sessions.create_session(tokens, user)
        results = await asyncio.gather(*[client.sessions.authenticate(sess.id) for _ in range(50)])
        assert token_calls == 1
        assert all(r[0].tokens.access_token == "at-rotated" for r in results)
    finally:
        await store._client.execute("FLUSHDB")
        await client.aclose()
        await store.aclose()


def test_t13_multiprocess_concurrent_refresh() -> None:
    priv_jwk, _ = generate_instance_keypair()
    cfg = _make_config(jwk=priv_jwk)
    store = RedisSessionStore(REDIS_URL, config=cfg, namespace="t-mp", encryption_key=b"0" * 32)
    store._client.execute("FLUSHDB")
    now = dt.datetime.now(dt.UTC)
    user = UserContext(
        issuer="https://auth.lybkov.ru",
        subject="u1",
        session_id="11111111-1111-1111-1111-111111111111",
        session_expires_at=now + dt.timedelta(days=14),
    )
    tokens = OAuthTokens(
        access_token="at-old",
        token_type="Bearer",
        expires_in=300,
        refresh_token="rt-old",
        obtained_at=now - dt.timedelta(minutes=6),
    )
    from lybkov_auth.sessions.manager import _build_session

    sess = _build_session(cfg, tokens, user, now=now)
    store.create(sess)
    store.close()

    ctx = mp.get_context("spawn")
    q: mp.Queue[tuple[str, str]] = ctx.Queue()
    procs = [
        ctx.Process(target=_multiprocess_worker, args=(REDIS_URL, "t-mp", sess.id, priv_jwk, q))
        for _ in range(3)
    ]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=15)

    outcomes = [q.get(timeout=5) for _ in procs]
    assert all(kind == "ok" for kind, _ in outcomes), outcomes
    # All processes must converge on the same rotated access token from the single winner
    assert len({val for _, val in outcomes}) == 1

    cleanup = RedisSessionStore(REDIS_URL, config=cfg, namespace="t-mp", encryption_key=b"0" * 32)
    cleanup._client.execute("FLUSHDB")
    cleanup.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("oauth_error", ["invalid_client", "unauthorized_client"])
async def test_t22_t23_t24_t25_t40_invalid_client_preserves_session_and_no_secrets_in_logs(
    caplog: pytest.LogCaptureFixture,
    oauth_error: str,
) -> None:
    priv_jwk, _ = generate_instance_keypair()
    cfg = _make_config(jwk=priv_jwk)
    assert cfg.refresh_lock_ttl_seconds >= 30.0
    assert cfg.refresh_lock_wait_seconds >= 20.0

    store = AsyncRedisSessionStore(
        REDIS_URL, config=cfg, namespace="t-ic", encryption_key=b"0" * 32
    )
    await store._client.execute("FLUSHDB")

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": "https://auth.lybkov.ru",
                    "authorization_endpoint": "https://auth.lybkov.ru/oauth/authorize",
                    "token_endpoint": "https://auth.lybkov.ru/oauth/token",
                    "jwks_uri": "https://auth.lybkov.ru/.well-known/jwks.json",
                    "auth_integration_contract_version": "1.6",
                    "auth_refresh_recovery_contract_version": "1.0",
                    "refresh_recovery_supported": True,
                    "refresh_recovery_version": "1.0",
                },
            )
        if req.url.path == "/oauth/token":
            return httpx.Response(401, json={"error": oauth_error})
        return httpx.Response(404)

    client = AsyncAuthClient(cfg, session_store=store, transport=httpx.MockTransport(handler))
    try:
        caplog.set_level(logging.INFO, logger="lybkov_auth.sessions")
        now = dt.datetime.now(dt.UTC)
        user = UserContext(
            issuer="https://auth.lybkov.ru",
            subject="u1",
            session_id="11111111-1111-1111-1111-111111111111",
            session_expires_at=now + dt.timedelta(days=14),
        )
        tokens = OAuthTokens(
            access_token="secret_access_token_xyz",
            token_type="Bearer",
            expires_in=300,
            refresh_token="secret_refresh_token_xyz",
            obtained_at=now - dt.timedelta(minutes=6),
        )
        sess = await client.sessions.create_session(tokens, user)
        with pytest.raises(ClientConfigurationError):
            await client.sessions.authenticate(sess.id)

        # Session MUST still exist in Redis after invalid_client
        preserved = await store.get(sess.id)
        assert preserved is not None
        assert preserved.tokens.refresh_token == "secret_refresh_token_xyz"

        # No secrets or raw session_id in logs
        log_text = "\n".join(r.getMessage() for r in caplog.records)
        assert "session.created" in log_text
        assert "session.refresh_failed reason=invalid_client" in log_text
        assert "secret_access_token_xyz" not in log_text
        assert "secret_refresh_token_xyz" not in log_text
        assert "super_secret_value" not in log_text
        assert sess.id not in log_text
    finally:
        await store._client.execute("FLUSHDB")
        await client.aclose()
        await store.aclose()
