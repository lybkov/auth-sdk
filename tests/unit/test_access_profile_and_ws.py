"""Tests for online access validation, fail-closed, profile, permissions, WS/SSE guard (T33-T44)."""

from __future__ import annotations

import threading
from datetime import timedelta

import httpx
import pytest

from lybkov_auth import (
    AuthClient,
    AuthenticationError,
    AuthUnavailableError,
    PermissionDeniedError,
    RateLimitError,
)
from lybkov_auth.models.common import utcnow
from tests.unit.conftest import (
    TEST_ISSUER,
    RouterTransport,
    discovery_payload,
    json_response,
    make_config,
)


def test_online_access_fail_closed_401_403_429_503_t33_to_t37() -> None:
    mode = {"case": "ok"}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/access/validate":
            c = mode["case"]
            if c == "ok":
                return json_response(
                    200,
                    {
                        "active": True,
                        "allowed": True,
                        "sub": "550e8400-e29b-41d4-a716-446655440000",
                        "scopes": ["openid", "profile"],
                        "permissions": ["items.read"],
                        "roles": ["administrator"],
                        "session_expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
                    },
                )
            if c == "inactive":
                return json_response(200, {"active": False, "allowed": False})
            if c == "forbidden":
                return json_response(
                    200,
                    {
                        "active": True,
                        "allowed": False,
                        "sub": "550e8400-e29b-41d4-a716-446655440000",
                        "scopes": ["openid"],
                        "permissions": [],
                        "roles": ["user"],
                    },
                )
            if c == "429":
                return json_response(429, {"error": "rate_limited", "retry_after": 30})
            if c == "503":
                return json_response(503, {"error": "db_down"})
            if c == "timeout":
                raise httpx.ReadTimeout("timed out")
        return json_response(404, {})

    with AuthClient(make_config(), transport=RouterTransport(handler)) as auth:
        dec = auth.access.require("tok-1", required_permissions=("items.read",))
        assert dec.user is not None
        assert dec.user.has_role("administrator") is True
        assert dec.user.has_permission("items.read") is True
        assert dec.user.has_all_permissions("items.read", "items.write") is False

        mode["case"] = "inactive"
        with pytest.raises(AuthenticationError):
            auth.access.require("tok-1")

        mode["case"] = "forbidden"
        with pytest.raises(PermissionDeniedError):
            auth.access.require("tok-1", required_permissions=("items.write",))

        mode["case"] = "429"
        with pytest.raises(RateLimitError):
            auth.access.require("tok-1")

        mode["case"] = "503"
        with pytest.raises(AuthUnavailableError):
            auth.access.require("tok-1")

        mode["case"] = "timeout"
        with pytest.raises(AuthUnavailableError):
            auth.access.require("tok-1")


def test_owner_only_and_multi_user_modes_t40_t41_t42_t43() -> None:
    role_box = {"roles": ["user"]}

    def handler(request: httpx.Request) -> httpx.Response:
        return json_response(
            200,
            {
                "active": True,
                "allowed": True,
                "sub": "550e8400-e29b-41d4-a716-446655440000",
                "scopes": ["openid"],
                "permissions": ["items.read"],
                "roles": role_box["roles"],
                "session_expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
            },
        )

    with AuthClient(
        make_config(access_mode="owner_only", access_cache_enabled=False),
        transport=RouterTransport(handler),
    ) as auth:
        with pytest.raises(PermissionDeniedError) as exc_info:
            auth.access.require("tok-1")
        assert exc_info.value.code == "owner_only_denied"

        role_box["roles"] = ["owner"]
        dec = auth.access.require("tok-1")
        assert dec.user is not None
        assert dec.user.has_role("owner") is True

    with AuthClient(
        make_config(access_mode="multi_user"), transport=RouterTransport(handler)
    ) as auth_multi:
        role_box["roles"] = ["user"]
        dec2 = auth_multi.access.require("tok-1")
        assert dec2.user is not None


def test_profile_and_protected_avatar_t38_t39() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return json_response(200, discovery_payload())
        if request.url.path == "/oauth/userinfo":
            assert request.headers.get("Authorization") == "Bearer at-1"
            return json_response(
                200,
                {
                    "sub": "550e8400-e29b-41d4-a716-446655440000",
                    "name": "Alice",
                    "preferred_username": "alice",
                    "email": "alice@example.test",
                    "email_verified": True,
                    "role": "administrator",
                    "roles": ["administrator"],
                    "permissions": ["items.read"],
                    "profile_version": 2,
                    "updated_at": 1765770000,
                    "picture": (
                        f"{TEST_ISSUER}/oauth/userinfo/picture/"
                        "550e8400-e29b-41d4-a716-446655440000/2?client_id=client-123"
                    ),
                    "profile_url": f"{TEST_ISSUER}/portal/profile",
                },
            )
        if request.url.path.startswith("/oauth/userinfo/picture/"):
            return httpx.Response(
                200,
                content=b"png fixture",
                headers={"Content-Type": "image/png", "Cache-Control": "no-store"},
            )
        return json_response(404, {})

    with AuthClient(make_config(), transport=RouterTransport(handler)) as auth:
        user = auth.profile.get_profile("at-1")
        assert user.name == "Alice"
        assert user.profile_version == 2
        assert user.identity_key == (TEST_ISSUER, "550e8400-e29b-41d4-a716-446655440000")
        assert user.has_role("administrator") is True

        pic = auth.profile.get_avatar("at-1", picture_url=user.picture)
        assert pic.content == b"png fixture"
        assert pic.content_type == "image/png"
        assert "portal/profile" in auth.profile.build_profile_url()


def test_websocket_sse_guard_t44() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] >= 2:
            return json_response(200, {"active": False, "allowed": False})
        return json_response(
            200,
            {
                "active": True,
                "allowed": True,
                "sub": "550e8400-e29b-41d4-a716-446655440000",
                "scopes": ["openid"],
                "permissions": [],
            },
        )

    with AuthClient(make_config(), transport=RouterTransport(handler)) as auth:
        # Anonymous WS/SSE forbidden
        with pytest.raises(AuthenticationError):
            auth.ws_guard.check_connect(None)

        dec = auth.ws_guard.check_connect("at-1")
        assert dec.active is True

        revoked_events: list[Exception] = []
        stop = threading.Event()
        auth.ws_guard.monitor_loop(
            lambda: "at-1",
            lambda exc: (revoked_events.append(exc), stop.set())[0],
            interval_seconds=0.02,
            stop_event=stop.is_set,
        )
        assert len(revoked_events) == 1
        assert isinstance(revoked_events[0], AuthenticationError)
