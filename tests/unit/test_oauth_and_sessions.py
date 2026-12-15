"""Tests for OAuth/OIDC, PKCE, State/Nonce, Sessions, Refresh Rotation & Logout (T17-T32)."""

from __future__ import annotations

import threading
import time
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from lybkov_auth import (
    AuthClient,
    BackChannelLogoutError,
    CSRFError,
    OAuthFlowError,
    PermissionDeniedError,
    SessionExpiredError,
    StateError,
    pkce_challenge,
)
from lybkov_auth.models.common import utcnow
from lybkov_auth.oauth import BACKCHANNEL_EVENT
from tests.unit.conftest import (
    TEST_ISSUER,
    KeyRing,
    RouterTransport,
    discovery_payload,
    json_response,
    make_config,
    make_id_token,
)


def test_oauth_pkce_state_nonce_and_mixup_t17_t18_t19_t23(keyring: KeyRing) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return json_response(200, discovery_payload())
        if request.url.path == "/oauth/jwks":
            return json_response(200, keyring.jwks())
        if request.url.path == "/oauth/token":
            assert request.headers.get("Authorization", "").startswith("Basic ")
            form = parse_qs(request.content.decode())
            assert form["code"] == ["auth-code-1"]
            return json_response(
                200,
                {
                    "access_token": "at-1",
                    "token_type": "Bearer",
                    "expires_in": 300,
                    "refresh_token": "rt-1",
                    "id_token": make_id_token(keyring, nonce=saved_nonce["v"]),
                    "scope": "openid profile offline_access",
                },
            )
        return json_response(404, {})

    saved_nonce = {"v": ""}
    with AuthClient(make_config(), transport=RouterTransport(handler)) as auth:
        url, req = auth.oauth.create_authorization_url()
        saved_nonce["v"] = req.nonce
        qs = parse_qs(urlsplit(url).query)
        assert qs["code_challenge_method"] == ["S256"]
        assert qs["code_challenge"][0] == pkce_challenge(req.code_verifier)

        # Mix-up protection: wrong iss in callback
        with pytest.raises(OAuthFlowError):
            auth.oauth.exchange_code("auth-code-1", state=req.state, iss="https://evil.test")

        # Valid exchange
        result = auth.oauth.exchange_code("auth-code-1", state=req.state, iss=TEST_ISSUER)
        assert result.tokens.access_token == "at-1"
        assert result.user.subject == "550e8400-e29b-41d4-a716-446655440000"

        # State replay rejected
        with pytest.raises(StateError):
            auth.oauth.exchange_code("auth-code-1", state=req.state, iss=TEST_ISSUER)


def test_public_client_restrictions_t24(keyring: KeyRing) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return json_response(200, discovery_payload())
        return json_response(404, {})

    cfg = make_config(client_type="public", client_secret=None, token_endpoint_auth_method="none")
    with AuthClient(cfg, transport=RouterTransport(handler)) as auth:
        with pytest.raises(PermissionDeniedError):
            auth.oauth.introspect_token("tok")
        with pytest.raises(PermissionDeniedError):
            auth.access.validate("tok")


def test_session_concurrent_refresh_and_logout_t25_to_t32(keyring: KeyRing) -> None:
    refresh_calls = 0
    refresh_lock = threading.Lock()
    token_state = {"current_at": "at-1", "fail_refresh": False}

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal refresh_calls
        if request.url.path == "/.well-known/openid-configuration":
            return json_response(200, discovery_payload())
        if request.url.path == "/oauth/jwks":
            return json_response(200, keyring.jwks())
        if request.url.path == "/oauth/token":
            with refresh_lock:
                refresh_calls += 1
                time.sleep(0.05)
                if token_state["fail_refresh"]:
                    return json_response(503, {"error": "unavailable"})
                token_state["current_at"] = f"at-{refresh_calls + 1}"
                return json_response(
                    200,
                    {
                        "access_token": token_state["current_at"],
                        "token_type": "Bearer",
                        "expires_in": 300,
                        "refresh_token": f"rt-{refresh_calls + 1}",
                    },
                )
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
                    "session_id": "22222222-2222-2222-2222-222222222222",
                    "session_expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
                },
            )
        if request.url.path == "/oauth/revoke":
            return json_response(200, {})
        return json_response(404, {})

    with AuthClient(make_config(), transport=RouterTransport(handler)) as auth:
        from lybkov_auth import OAuthTokens

        near_expiry = OAuthTokens(
            access_token="at-1",
            token_type="Bearer",
            expires_in=2,  # within 5s skew -> triggers coordinated refresh
            refresh_token="rt-1",
            scopes=("openid", "profile"),
        )
        session = auth.sessions.create_session(near_expiry)
        assert session.id != "" and session.csrf_token != ""

        # CSRF check
        with pytest.raises(CSRFError):
            auth.sessions.authenticate(session.id, verify_csrf=True, csrf_token="wrong")

        # Concurrent refresh: only 1 refresh call!
        results: list[str] = []
        errors: list[Exception] = []

        def worker() -> None:
            try:
                upd, _ = auth.sessions.authenticate(session.id)
                results.append(upd.tokens.access_token)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors
        assert refresh_calls == 1
        assert all(tok == "at-2" for tok in results)

        # Back-Channel Logout (T32)
        bcl_jwt = keyring.sign(
            {
                "iss": TEST_ISSUER,
                "aud": "client-123",
                "iat": int(time.time()),
                "jti": "bcl-jti-1",
                "sub": "550e8400-e29b-41d4-a716-446655440000",
                "events": {BACKCHANNEL_EVENT: {}},
            },
            typ="logout+jwt",
        )
        res = auth.backchannel.process(bcl_jwt, auth.sessions)
        assert res.status == "revoked"
        assert res.revoked_sessions == 1
        dup = auth.backchannel.process(bcl_jwt, auth.sessions)
        assert dup.status == "duplicate"

        with pytest.raises(SessionExpiredError):
            auth.sessions.get_session(session.id)

        # Reject logout token with nonce
        bad_bcl = keyring.sign(
            {
                "iss": TEST_ISSUER,
                "aud": "client-123",
                "iat": int(time.time()),
                "jti": "bcl-jti-2",
                "sub": "550e8400-e29b-41d4-a716-446655440000",
                "nonce": "bad",
                "events": {BACKCHANNEL_EVENT: {}},
            },
            typ="logout+jwt",
        )
        with pytest.raises(BackChannelLogoutError):
            auth.backchannel.process(bad_bcl, auth.sessions)


def test_global_logout_url_t31(keyring: KeyRing) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return json_response(200, discovery_payload())
        return json_response(404, {})

    with AuthClient(make_config(), transport=RouterTransport(handler)) as auth:
        url = auth.oauth.build_logout_url(id_token_hint="idt-1", state="st-1")
        assert url.startswith(f"{TEST_ISSUER}/oauth/logout")
        assert "id_token_hint=idt-1" in url
