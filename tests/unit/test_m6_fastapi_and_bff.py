"""Tests for FastAPI adapter and BFF contract (F01-F20, B01-B10)."""

from __future__ import annotations

import time
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi import Depends, FastAPI, WebSocket, WebSocketDisconnect
from fastapi.testclient import TestClient

from lybkov_auth import (
    AuthConfig,
    DeletionRequest,
    DeletionResult,
    SecretValue,
    UserContext,
)
from lybkov_auth.adapters.fastapi import FastAPIAuth
from lybkov_auth.models.common import utcnow
from tests.unit.conftest import (
    TEST_ISSUER,
    AsyncRouterTransport,
    KeyRing,
    discovery_payload,
    json_response,
    make_id_token,
)


def _make_fastapi_app(
    keyring: KeyRing,
    *,
    protect_by_default: bool = False,
    fail_mode: dict[str, str] | None = None,
) -> tuple[FastAPI, FastAPIAuth]:
    state = fail_mode or {"access": "ok", "nonce": ""}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return json_response(200, discovery_payload())
        if request.url.path == "/oauth/jwks":
            return json_response(200, keyring.jwks())
        if request.url.path == "/oauth/token":
            return json_response(
                200,
                {
                    "access_token": "at-fastapi-1",
                    "token_type": "Bearer",
                    "expires_in": 300,
                    "refresh_token": "rt-fastapi-1",
                    "id_token": make_id_token(keyring, nonce=state["nonce"]),
                    "scope": "openid profile email offline_access",
                },
            )
        if request.url.path == "/api/v1/access/validate":
            mode = state["access"]
            if mode == "429":
                return json_response(429, {"error": "rate_limited"})
            if mode == "503":
                return json_response(503, {"error": "down"})
            if mode == "401":
                return json_response(200, {"active": False, "allowed": False})
            if mode == "403":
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
            return json_response(
                200,
                {
                    "active": True,
                    "allowed": True,
                    "sub": "550e8400-e29b-41d4-a716-446655440000",
                    "scopes": ["openid", "profile"],
                    "permissions": ["items.read"],
                    "roles": ["administrator"],
                    "session_id": "22222222-2222-2222-2222-222222222222",
                    "session_expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
                },
            )
        if request.url.path == "/oauth/userinfo":
            return json_response(
                200,
                {
                    "sub": "550e8400-e29b-41d4-a716-446655440000",
                    "name": "FastAPI User",
                    "profile_version": 3,
                    "roles": ["administrator"],
                    "permissions": ["items.read"],
                },
            )
        if request.url.path.startswith("/oauth/userinfo/picture/"):
            return httpx.Response(
                200, content=b"png fixture", headers={"Content-Type": "image/png"}
            )
        if request.url.path == "/oauth/revoke":
            return json_response(200, {})
        if request.url.path == "/api/v1/applications/diagnostics/report":
            return json_response(201, {"accepted": True, "sequence": 1})
        return json_response(404, {})

    cfg = AuthConfig(
        issuer=TEST_ISSUER,
        application_slug="fastapi-app",
        application_name="FastAPI App",
        application_url="https://app.example.test",
        client_id="client-123",
        client_secret=SecretValue("secret-123"),
        redirect_uri="https://app.example.test/auth/callback",
        cookie_secure=False,
    )
    app = FastAPI()
    auth = FastAPIAuth(cfg, transport=AsyncRouterTransport(handler))

    @auth.data_deletion_handler()
    async def handle_del(req: DeletionRequest) -> DeletionResult:
        return DeletionResult(
            personal_data_deleted=True,
            sessions_revoked=True,
            backup_restore_protected=True,
        )

    auth.install(
        app,
        protect_by_default=protect_by_default,
        public_paths=("/health",),
        cors_origins=("https://app.example.test",),
    )

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/profile")
    async def profile(user: UserContext = Depends(auth.require_user)) -> dict[str, object]:
        return {"sub": user.subject}

    @app.get("/api/optional")
    async def optional(user: UserContext | None = Depends(auth.optional_user)) -> dict[str, object]:
        return {"auth": user is not None}

    @app.get("/api/items")
    async def items(
        user: UserContext = Depends(auth.require_permission("items.read")),
    ) -> dict[str, str]:
        return {"sub": user.subject}

    @app.get("/api/admin")
    async def admin(
        user: UserContext = Depends(auth.require_role("administrator")),
    ) -> dict[str, str]:
        return {"sub": user.subject}

    @app.websocket("/ws")
    async def ws(websocket: WebSocket) -> None:
        user, stop_event, task = await auth.accept_websocket(
            websocket, required_permissions=("items.read",), recheck_interval=0.05
        )
        try:
            await websocket.send_text(f"hello:{user.subject}")
            while not stop_event.is_set():
                await websocket.receive_text()
        except WebSocketDisconnect:
            pass
        finally:
            stop_event.set()
            task.cancel()

    return app, auth


def test_fastapi_bff_login_routes_rbac_fail_closed_and_ws_f01_to_f20_b01_to_b10(
    keyring: KeyRing,
) -> None:
    state = {"access": "ok", "nonce": ""}
    app, auth = _make_fastapi_app(keyring, fail_mode=state)

    with TestClient(app) as client:
        # Public route works
        assert client.get("/health").status_code == 200
        assert client.get("/api/optional").json() == {"auth": False}
        assert client.get("/api/profile").status_code == 401

        # B04: Open redirect in return_to blocked
        login_resp = client.get("/auth/login?return_to=https://evil.com", follow_redirects=False)
        assert login_resp.status_code == 302
        qs = parse_qs(urlsplit(login_resp.headers["location"]).query)
        oauth_state = qs["state"][0]
        # Peek nonce from pending store? Or use callback via saved nonce:
        req_obj = auth.core._pending_store._sync._items[oauth_state]  # type: ignore[attr-defined]
        decoded_req = auth.core._pending_store._sync._decode(oauth_state, req_obj)  # type: ignore[attr-defined]
        state["nonce"] = decoded_req.nonce

        callback_path = (
            f"/auth/callback?code=c1&state={oauth_state}&iss={TEST_ISSUER}&return_to=//evil.com"
        )
        client.cookies.clear()
        rejected = client.get(callback_path, follow_redirects=False)
        assert rejected.json()["error"]["code"] == "invalid_state"
        client.cookies.update(login_resp.cookies)

        cb_resp = client.get(callback_path, follow_redirects=False)
        assert cb_resp.status_code == 302
        assert cb_resp.headers["location"] == "/"
        assert "lybkov_auth_session" in cb_resp.cookies
        assert "lybkov_auth_csrf" in cb_resp.cookies
        csrf = cb_resp.cookies["lybkov_auth_csrf"]
        client.cookies.update(login_resp.cookies)
        rejected = client.get(callback_path, follow_redirects=False)
        assert rejected.json()["error"]["code"] == "invalid_state"


        # Authenticated routes
        assert client.get("/api/profile").status_code == 200
        assert client.get("/api/items").status_code == 200
        assert client.get("/api/admin").status_code == 200
        assert client.get("/api/optional").json() == {"auth": True}
        assert client.get("/auth/session").json()["authenticated"] is True
        me = client.get("/auth/me").json()
        assert me["name"] == "FastAPI User"
        assert "access_token" not in me and "refresh_token" not in me

        # Protected avatar
        av = client.get("/auth/avatar")
        assert av.status_code == 200
        assert av.headers["cache-control"] == "no-store"

        # Registration & deletion status
        assert client.get("/auth/registration/status").json()["status"] == "ready"
        assert client.get("/auth/data-deletion/status").json()["ready"] is True

        # F14 / F15 / B10: 403 and 429->503 preserve session
        auth.core.access.invalidate_all()
        state["access"] = "403"
        assert client.get("/api/items").status_code == 403
        state["access"] = "429"
        assert client.get("/api/items").status_code == 503
        state["access"] = "ok"
        assert client.get("/api/items").status_code == 200

        # B02: CSRF required on logout
        assert client.post("/auth/logout").status_code == 403
        assert client.post("/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
        assert client.get("/api/profile").status_code == 401

        # F19: WebSocket Guard rejects anonymous & accepts Bearer
        with pytest.raises(Exception):
            with client.websocket_connect("/ws"):
                pass
        with client.websocket_connect(
            "/ws", headers={"Authorization": "Bearer at-fastapi-1"}
        ) as ws:
            msg = ws.receive_text()
            assert msg.startswith("hello:")
            time.sleep(0.08)


def test_fastapi_protect_by_default_mode(keyring: KeyRing) -> None:
    app, _ = _make_fastapi_app(keyring, protect_by_default=True)
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/api/optional").status_code == 401
