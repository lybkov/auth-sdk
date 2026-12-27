"""Tests ensuring client_id=pending is never sent in OAuth authorization or logout URLs."""

from __future__ import annotations

import pytest

from lybkov_auth import (
    AuthConfig,
    ClientConfigurationError,
    RegistrationPendingError,
)
from lybkov_auth.oauth.client import AsyncOAuthClient, OAuthClient
from lybkov_auth.storage.memory import (
    AsyncInMemoryPendingAuthorizationStore,
    InMemoryPendingAuthorizationStore,
)


class _DummyDiscovery:
    def get_discovery(self) -> dict[str, str]:
        return {
            "authorization_endpoint": "https://auth.example.com/oauth/authorize",
            "end_session_endpoint": "https://auth.example.com/oauth/logout",
            "token_endpoint": "https://auth.example.com/oauth/token",
        }


class _AsyncDummyDiscovery:
    async def get_discovery(self) -> dict[str, str]:
        return _DummyDiscovery().get_discovery()


def test_require_client_id_rejects_pending_and_missing() -> None:
    cfg_pending_slug = AuthConfig(
        issuer="https://auth.example.com",
        client_id=None,
        application_slug="demo-app",
        redirect_uri="https://app.example.com/auth/callback",
    )
    assert not cfg_pending_slug.has_valid_client_id
    with pytest.raises(RegistrationPendingError) as exc_info:
        cfg_pending_slug.require_client_id()
    assert exc_info.value.code == "registration_pending"

    cfg_literal_pending = AuthConfig(
        issuer="https://auth.example.com",
        client_id="pending",
        redirect_uri="https://app.example.com/auth/callback",
    )
    assert not cfg_literal_pending.has_valid_client_id
    with pytest.raises(RegistrationPendingError):
        cfg_literal_pending.require_client_id()

    cfg_unconfigured = AuthConfig(
        issuer="https://auth.example.com",
        client_id=None,
        redirect_uri="https://app.example.com/auth/callback",
    )
    with pytest.raises(ClientConfigurationError) as cfg_exc:
        cfg_unconfigured.require_client_id()
    assert cfg_exc.value.code == "invalid_client"


def test_sync_oauth_client_blocks_pending_client_id() -> None:
    cfg = AuthConfig(
        issuer="https://auth.example.com",
        client_id="pending",
        application_slug="demo-app",
        redirect_uri="https://app.example.com/auth/callback",
    )
    client = OAuthClient(
        cfg,
        None,  # type: ignore[arg-type]
        _DummyDiscovery(),  # type: ignore[arg-type]
        InMemoryPendingAuthorizationStore(),
    )
    with pytest.raises(RegistrationPendingError):
        client.create_authorization_url()
    with pytest.raises(RegistrationPendingError):
        client.build_logout_url()


@pytest.mark.asyncio
async def test_async_oauth_client_blocks_pending_client_id() -> None:
    cfg = AuthConfig(
        issuer="https://auth.example.com",
        client_id=None,
        application_slug="demo-app",
        redirect_uri="https://app.example.com/auth/callback",
    )
    client = AsyncOAuthClient(
        cfg,
        None,  # type: ignore[arg-type]
        _AsyncDummyDiscovery(),  # type: ignore[arg-type]
        AsyncInMemoryPendingAuthorizationStore(),
    )
    with pytest.raises(RegistrationPendingError):
        await client.create_authorization_url()
    with pytest.raises(RegistrationPendingError):
        await client.build_logout_url()
