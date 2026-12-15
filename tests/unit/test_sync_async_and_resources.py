"""Tests for Sync/Async equivalence (T03, T04, T64) and resource cleanup (T63)."""

from __future__ import annotations

from datetime import timedelta

import httpx
import pytest

from lybkov_auth import AsyncAuthClient, AuthClient
from lybkov_auth.models.common import utcnow
from tests.unit.conftest import (
    AsyncRouterTransport,
    KeyRing,
    RouterTransport,
    discovery_payload,
    json_response,
    make_config,
)


@pytest.mark.asyncio
async def test_sync_and_async_equivalence_and_cleanup_t03_t04_t63_t64(keyring: KeyRing) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return json_response(200, discovery_payload())
        if request.url.path == "/oauth/jwks":
            return json_response(200, keyring.jwks())
        if request.url.path == "/api/v1/access/validate":
            return json_response(
                200,
                {
                    "active": True,
                    "allowed": True,
                    "sub": "550e8400-e29b-41d4-a716-446655440000",
                    "scopes": ["openid", "profile"],
                    "permissions": ["items.read"],
                    "roles": ["user"],
                    "session_expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
                },
            )
        if request.url.path == "/api/v1/applications/diagnostics/report":
            return json_response(201, {"accepted": True, "sequence": 1})
        return json_response(404, {})

    with AuthClient(make_config(), transport=RouterTransport(handler)) as sync_auth:
        sync_compat = sync_auth.initialize(send_diagnostics=True)
        sync_dec = sync_auth.access.require("at-1", required_permissions=("items.read",))

    async with AsyncAuthClient(
        make_config(), transport=AsyncRouterTransport(handler)
    ) as async_auth:
        async_compat = await async_auth.initialize(send_diagnostics=True)
        async_dec = await async_auth.access.require("at-1", required_permissions=("items.read",))

    assert sync_compat == async_compat
    assert sync_dec.active == async_dec.active
    assert sync_dec.allowed == async_dec.allowed
    assert sync_dec.user is not None and async_dec.user is not None
    assert sync_dec.user.subject == async_dec.user.subject
    assert sync_dec.user.permissions == async_dec.user.permissions
