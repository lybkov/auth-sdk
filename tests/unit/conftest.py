"""Shared fixtures and mock Auth HTTP transport for unit tests."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from joserfc import jwk, jwt

from lybkov_auth import AuthConfig, SecretValue

TEST_ISSUER = "https://auth.example.test"


class KeyRing:
    def __init__(self) -> None:
        self.keys: dict[str, jwk.RSAKey] = {}
        self.current_kid = self.add_key("key-1")

    def add_key(self, kid: str) -> str:
        self.keys[kid] = jwk.RSAKey.generate_key(2048, parameters={"kid": kid, "use": "sig"})
        self.current_kid = kid
        return kid

    def jwks(self) -> dict[str, Any]:
        return {
            "keys": [
                {**key.as_dict(private=False), "kid": kid, "use": "sig", "alg": "RS256"}
                for kid, key in self.keys.items()
            ]
        }

    def sign(
        self,
        claims: dict[str, Any],
        *,
        kid: str | None = None,
        typ: str = "JWT",
    ) -> str:
        target_kid = kid or self.current_kid
        key = self.keys[target_kid]
        return str(jwt.encode({"alg": "RS256", "kid": target_kid, "typ": typ}, claims, key))


@pytest.fixture()
def keyring() -> KeyRing:
    return KeyRing()


def make_config(**overrides: Any) -> AuthConfig:
    defaults: dict[str, Any] = {
        "issuer": TEST_ISSUER,
        "application_slug": "example",
        "application_name": "Example App",
        "application_url": "https://app.example.test",
        "application_version": "1.2.3",
        "client_id": "client-123",
        "client_secret": SecretValue("super-secret-value"),
        "redirect_uri": "https://app.example.test/auth/callback",
        "post_logout_redirect_uri": "https://app.example.test/",
        "scopes": ("openid", "profile", "email", "offline_access"),
        "allow_private_network": False,
    }
    defaults.update(overrides)
    return AuthConfig(**defaults)


def discovery_payload(issuer: str = TEST_ISSUER, **extra: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/oauth/authorize",
        "token_endpoint": f"{issuer}/oauth/token",
        "userinfo_endpoint": f"{issuer}/oauth/userinfo",
        "jwks_uri": f"{issuer}/oauth/jwks",
        "revocation_endpoint": f"{issuer}/oauth/revoke",
        "introspection_endpoint": f"{issuer}/oauth/introspect",
        "end_session_endpoint": f"{issuer}/oauth/logout",
        "backchannel_logout_supported": True,
        "backchannel_logout_session_supported": True,
        "response_types_supported": ["code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "client_secret_post",
            "none",
        ],
        "auth_api_version": "v1",
        "auth_integration_contract_version": "1.4",
        "auth_diagnostic_contract_version": "1.0",
        "auth_data_deletion_contract_version": "1.0",
    }
    payload.update(extra)
    return payload


class RouterTransport(httpx.BaseTransport):
    """Sync httpx transport routing requests to a handler callable."""

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        self._handler = handler

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        return self._handler(request)


class AsyncRouterTransport(httpx.AsyncBaseTransport):
    """Async httpx transport routing requests to a handler callable."""

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        self._handler = handler

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return self._handler(request)


def json_response(
    status_code: int, data: Any, headers: dict[str, str] | None = None
) -> httpx.Response:
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    return httpx.Response(status_code, content=json.dumps(data).encode("utf-8"), headers=hdrs)


def make_id_token(
    keyring: KeyRing,
    *,
    issuer: str = TEST_ISSUER,
    sub: str = "550e8400-e29b-41d4-a716-446655440000",
    aud: str = "client-123",
    nonce: str | None = None,
    sid: str = "sess-1",
    ttl: int = 300,
    kid: str | None = None,
) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": issuer,
        "sub": sub,
        "aud": aud,
        "iat": now,
        "exp": now + ttl,
        "sid": sid,
        "auth_time": now,
    }
    if nonce is not None:
        claims["nonce"] = nonce
    return keyring.sign(claims, kid=kid, typ="JWT")
