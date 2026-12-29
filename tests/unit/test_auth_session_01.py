"""Regression tests for AUTH_SESSION_01 (F01 session lifecycle & F02 access cache)."""

from __future__ import annotations

import asyncio
import base64
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from lybkov_auth import (
    AuthClient,
    AuthConfig,
    AuthUnavailableError,
    OAuthTokens,
    SecretValue,
    SessionNotFoundError,
    UserContext,
)
from lybkov_auth.adapters.fastapi import FastAPIAuth
from lybkov_auth.models.common import utcnow
from lybkov_auth.sessions.manager import _absolute_expiry, _recompute_expiry
from lybkov_auth.storage.file import FileSessionStore
from lybkov_auth.storage.sqlite import SQLiteStorage

ISSUER = "https://auth.example.test"


def _make_config(**overrides: Any) -> AuthConfig:
    defaults: dict[str, Any] = {
        "issuer": ISSUER,
        "application_slug": "app-test",
        "application_name": "Test App",
        "application_url": "https://app.example.test",
        "client_id": "cid-test",
        "client_secret": SecretValue("sec-test"),
        "redirect_uri": "https://app.example.test/auth/callback",
        "storage_encryption_key": SecretValue(
            base64.urlsafe_b64encode(b"0123456789abcdef0123456789abcdef").decode()
        ),
        "access_retries": 0,
    }
    defaults.update(overrides)
    return AuthConfig(**defaults)


def _json_response(status: int, payload: dict[str, Any]) -> httpx.Response:
    return httpx.Response(status, json=payload)


def test_f01_default_30d_ttl_and_central_cap() -> None:
    cfg = _make_config()
    assert cfg.local_session_ttl_seconds == 30 * 86400

    now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
    user_30d = UserContext(
        subject="sub-1",
        issuer=ISSUER,
        session_expires_at=now + timedelta(days=30),
    )
    assert _absolute_expiry(cfg, user_30d, now) == now + timedelta(days=30)

    # Central policy shorter than 30d -> capped by central policy
    user_7d = UserContext(
        subject="sub-1",
        issuer=ISSUER,
        session_expires_at=now + timedelta(days=7),
    )
    assert _absolute_expiry(cfg, user_7d, now) == now + timedelta(days=7)

    # Central policy longer than 30d -> capped at 30d
    user_60d = UserContext(
        subject="sub-1",
        issuer=ISSUER,
        session_expires_at=now + timedelta(days=60),
    )
    assert _absolute_expiry(cfg, user_60d, now) == now + timedelta(days=30)


def test_f01_idle_ttl_never_exceeds_absolute_cap() -> None:
    cfg = _make_config(
        local_session_ttl_seconds=30 * 86400,
        local_session_idle_ttl_seconds=7200,
    )
    created = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
    user = UserContext(
        subject="sub-1",
        issuer=ISSUER,
        session_expires_at=created + timedelta(days=30),
    )
    from lybkov_auth.models.session import LocalSession

    sess = LocalSession(
        id="s1",
        csrf_token="c1",
        user=user,
        tokens=OAuthTokens(access_token="at1", token_type="Bearer", expires_in=300),
        created_at=created,
        expires_at=created + timedelta(seconds=7200),
    )
    # Activity at +29d + 23h -> capped at created + 30d (no infinite extension)
    late = created + timedelta(days=29, hours=23)
    assert _recompute_expiry(cfg, sess, user, late) == created + timedelta(days=30)


def test_f01_session_survives_60_and_120_minutes_with_access_refresh(
    tmp_path: Path,
) -> None:
    refresh_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal refresh_calls
        if request.url.path == "/.well-known/openid-configuration":
            return _json_response(
                200,
                {
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/oauth/authorize",
                    "token_endpoint": f"{ISSUER}/oauth/token",
                    "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
                },
            )
        if request.url.path == "/api/v1/access/validate":
            return _json_response(
                200,
                {
                    "active": True,
                    "allowed": True,
                    "sub": "user-1",
                    "scopes": ["openid", "profile"],
                    "permissions": [],
                    "roles": ["user"],
                    "session_expires_at": (utcnow() + timedelta(days=30)).isoformat(),
                },
            )
        if request.url.path == "/oauth/token":
            refresh_calls += 1
            return _json_response(
                200,
                {
                    "access_token": f"at-refreshed-{refresh_calls}",
                    "token_type": "Bearer",
                    "expires_in": 300,
                    "refresh_token": f"rt-refreshed-{refresh_calls}",
                },
            )
        return _json_response(404, {"error": "not_found"})

    store_file = tmp_path / "sessions.json"
    cfg = _make_config(credentials_store=str(tmp_path / "creds.json"))

    with AuthClient(
        cfg,
        session_store=FileSessionStore(store_file, encryption_key=cfg.storage_encryption_key),
        transport=httpx.MockTransport(handler),
    ) as client:
        sess = client.sessions.create_session(
            OAuthTokens(
                access_token="at-initial",
                token_type="Bearer",
                expires_in=300,
                refresh_token="rt-initial",
            )
        )
        assert (sess.expires_at - sess.created_at) >= timedelta(days=29, hours=23)

        # Simulate elapsed time at 10, 15, 30, 60, 120 minutes by expiring access token
        for _minute in (10, 15, 30, 60, 120):
            current = client.sessions.get_session(sess.id)
            expired_tok = OAuthTokens(
                access_token=current.tokens.access_token,
                token_type="Bearer",
                expires_in=300,
                refresh_token=current.tokens.refresh_token,
                obtained_at=utcnow() - timedelta(minutes=10),
            )
            from dataclasses import replace

            client.sessions._store.replace(
                replace(current, tokens=expired_tok, version=current.version + 1),
                expected_version=current.version,
            )
            updated, decision = client.sessions.authenticate(sess.id)
            assert decision.active is True
            assert updated.tokens.access_token.startswith("at-refreshed-")

    assert refresh_calls == 5

    # Simulate app restart with SQLite store: session still valid
    db_path = tmp_path / "sessions.sqlite3"
    with AuthClient(
        cfg,
        session_store=SQLiteStorage(db_path, encryption_key=cfg.storage_encryption_key),
        transport=httpx.MockTransport(handler),
    ) as c1:
        s1 = c1.sessions.create_session(
            OAuthTokens(
                access_token="at-1",
                token_type="Bearer",
                expires_in=300,
                refresh_token="rt-1",
            )
        )
    with AuthClient(
        cfg,
        session_store=SQLiteStorage(db_path, encryption_key=cfg.storage_encryption_key),
        transport=httpx.MockTransport(handler),
    ) as c2:
        restored, _ = c2.sessions.authenticate(s1.id)
        assert restored.id == s1.id


def test_f01_fastapi_syncs_session_and_csrf_cookies_on_refresh() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return _json_response(
                200,
                {
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/oauth/authorize",
                    "token_endpoint": f"{ISSUER}/oauth/token",
                    "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
                },
            )
        if request.url.path == "/api/v1/access/validate":
            return _json_response(
                200,
                {
                    "active": True,
                    "allowed": True,
                    "sub": "user-1",
                    "scopes": ["openid"],
                    "permissions": [],
                    "roles": ["user"],
                    "session_expires_at": (utcnow() + timedelta(days=30)).isoformat(),
                },
            )
        if request.url.path == "/oauth/token":
            return _json_response(
                200,
                {
                    "access_token": "at-new",
                    "token_type": "Bearer",
                    "expires_in": 300,
                    "refresh_token": "rt-new",
                },
            )
        return _json_response(404, {})

    cfg = _make_config(cookie_secure=False)
    fb = FastAPIAuth(cfg, transport=httpx.MockTransport(handler))
    app = FastAPI()
    fb.install(app)

    @app.get("/protected")
    async def protected(user: Any = Depends(fb.require_user)) -> dict[str, str]:
        return {"sub": user.subject}

    with TestClient(app) as tc:
        sess = asyncio.run(
            fb.core.sessions.create_session(
                OAuthTokens(
                    access_token="at-old",
                    token_type="Bearer",
                    expires_in=1,
                    refresh_token="rt-old",
                    obtained_at=utcnow() - timedelta(minutes=5),
                )
            )
        )
        tc.cookies.set(cfg.cookie_name, sess.id)
        resp = tc.get("/protected")
        assert resp.status_code == 200
        set_cookies = resp.headers.get_list("set-cookie")
        assert any(cfg.cookie_name in c for c in set_cookies)
        assert any(cfg.csrf_cookie_name in c for c in set_cookies)


def test_f02_cache_reduces_requests_and_never_caches_errors_or_expired() -> None:
    calls = 0
    mode = {"status": 200, "exp": (utcnow() + timedelta(minutes=5)).isoformat()}

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if mode["status"] != 200:
            return _json_response(mode["status"], {"error": {"code": "unavailable"}})
        return _json_response(
            200,
            {
                "active": True,
                "allowed": True,
                "sub": "user-1",
                "scopes": ["openid"],
                "permissions": ["read"],
                "roles": ["user"],
                "expires_at": mode["exp"],
                "session_expires_at": (utcnow() + timedelta(days=30)).isoformat(),
            },
        )

    cfg = _make_config(
        access_cache_enabled=True, access_cache_ttl_seconds=15.0, access_cache_max_entries=2
    )
    with AuthClient(cfg, transport=httpx.MockTransport(handler)) as auth:
        # 50 identical checks -> 1 upstream call (>98% reduction)
        for _ in range(50):
            dec = auth.access.require("tok-1", required_scopes=("openid",))
            assert dec.active
        assert calls == 1
        metrics = auth.access.cache_metrics()
        assert metrics["hits"] == 49
        assert metrics["misses"] == 1

        # 503 must NEVER be cached
        mode["status"] = 503
        with pytest.raises(AuthUnavailableError):
            auth.access.require("tok-503")
        with pytest.raises(AuthUnavailableError):
            auth.access.require("tok-503")
        assert calls == 3

        # LRU eviction with max_entries=2
        mode["status"] = 200
        auth.access.require("tok-2")
        auth.access.require("tok-3")
        assert auth.access.cache_metrics()["evictions"] >= 1

        # Invalidation by subject clears user entries
        removed = auth.access.invalidate(subject="user-1", issuer=ISSUER)
        assert removed >= 1
        auth.access.require("tok-3")
        assert calls == 6

        # Token with short expires_at (0.05s) must NOT be served after expiry
        mode["exp"] = (utcnow() + timedelta(milliseconds=50)).isoformat()
        auth.access.require("tok-short")
        time.sleep(0.08)
        calls_before = calls
        auth.access.require("tok-short")
        assert calls == calls_before + 1


def test_f02_session_logout_and_backchannel_invalidate_cache() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return _json_response(
            200,
            {
                "active": True,
                "allowed": True,
                "sub": "user-bc",
                "sid": "sid-bc",
                "scopes": ["openid"],
                "permissions": [],
                "roles": ["user"],
                "session_expires_at": (utcnow() + timedelta(days=30)).isoformat(),
            },
        )

    cfg = _make_config(access_cache_enabled=True, access_cache_ttl_seconds=15.0)
    with AuthClient(cfg, transport=httpx.MockTransport(handler)) as auth:
        sess = auth.sessions.create_session(
            OAuthTokens(access_token="at-bc", token_type="Bearer", expires_in=300)
        )
        auth.sessions.authenticate(sess.id)
        auth.sessions.authenticate(sess.id)
        assert calls == 2  # 1 create_session + 1 authenticate (second hit cache)

        auth.sessions.revoke_matching("user-bc", None)
        assert auth.access.cache_metrics()["size"] == 0
        with pytest.raises(SessionNotFoundError):
            auth.sessions.authenticate(sess.id)
