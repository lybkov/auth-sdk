"""R02 security tests for access validation caching and single-flight isolation."""

from __future__ import annotations

import base64
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from lybkov_auth import (
    AuthClient,
    AuthConfig,
    AuthenticationError,
    OAuthTokens,
    PermissionDeniedError,
    SecretValue,
)
from lybkov_auth.models.common import utcnow
from lybkov_auth.storage.sqlite import SQLiteStorage

ISSUER = "https://auth.example.test"


def _cfg(**overrides: Any) -> AuthConfig:
    defaults: dict[str, Any] = {
        "issuer": ISSUER,
        "application_slug": "app-r02",
        "application_name": "R02 App",
        "application_url": "https://app.example.test",
        "client_id": "cid-r02",
        "client_secret": SecretValue("sec-r02"),
        "redirect_uri": "https://app.example.test/auth/callback",
        "storage_encryption_key": SecretValue(
            base64.urlsafe_b64encode(b"0123456789abcdef0123456789abcdef").decode()
        ),
        "access_retries": 0,
    }
    defaults.update(overrides)
    return AuthConfig(**defaults)


def test_r02_cache_disabled_by_default_zero_revocation_delay(tmp_path: Path) -> None:
    cfg = _cfg()
    assert cfg.access_cache_enabled is False

    state: dict[str, Any] = {
        "active": True,
        "allowed": True,
        "roles": ["user"],
        "permissions": ["items.read"],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/access/validate":
            return httpx.Response(
                200,
                json={
                    "active": state["active"],
                    "allowed": state["allowed"],
                    "sub": "u-r02",
                    "scopes": ["openid"],
                    "permissions": state["permissions"],
                    "roles": state["roles"],
                    "session_expires_at": (utcnow() + timedelta(days=30)).isoformat(),
                },
            )
        return httpx.Response(404, json={})

    db_path = tmp_path / "r02.sqlite3"
    s1 = SQLiteStorage(db_path, encryption_key=cfg.storage_encryption_key)
    s2 = SQLiteStorage(db_path, encryption_key=cfg.storage_encryption_key)

    # Simulate two independent workers/instances sharing DB
    with (
        AuthClient(cfg, session_store=s1, transport=httpx.MockTransport(handler)) as worker1,
        AuthClient(cfg, session_store=s2, transport=httpx.MockTransport(handler)) as worker2,
    ):
        sess = worker1.sessions.create_session(
            OAuthTokens(access_token="at-r02", token_type="Bearer", expires_in=300)
        )
        _, dec1 = worker1.sessions.authenticate(sess.id)
        assert dec1.active

        # Role / permission change on Auth -> immediate (0s) on worker2
        state["permissions"] = []
        with pytest.raises(PermissionDeniedError):
            worker2.sessions.authenticate(sess.id, required_permissions=("items.read",))

        # User blocked / Bearer revoked on Auth -> immediate (0s) on both workers
        state["active"] = False
        with pytest.raises(AuthenticationError):
            worker1.access.require("at-r02")
        with pytest.raises(AuthenticationError):
            worker2.access.require("at-r02")


def test_r02_opt_in_cache_isolation_and_invalidation() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        body = request.read().decode()
        sub = "u-1" if "tok-1" in body else "u-2"
        return httpx.Response(
            200,
            json={
                "active": True,
                "allowed": True,
                "sub": sub,
                "scopes": ["openid"],
                "permissions": ["read"] if sub == "u-1" else [],
                "roles": ["user"],
                "session_expires_at": (utcnow() + timedelta(days=30)).isoformat(),
            },
        )

    cfg = _cfg(access_cache_enabled=True, access_cache_ttl_seconds=15.0)
    with AuthClient(cfg, transport=httpx.MockTransport(handler)) as client:
        d1 = client.access.require("tok-1", required_permissions=("read",))
        assert d1.user is not None and d1.user.subject == "u-1"
        # Different user/token must never hit u-1's cached decision
        with pytest.raises(PermissionDeniedError):
            client.access.require("tok-2", required_permissions=("read",))
        assert calls == 2
