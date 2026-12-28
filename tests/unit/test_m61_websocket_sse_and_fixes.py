"""Tests for TEST-05 (WebSocket & SSE real ASGI lifecycle) and PRE-01..PRE-06 regressions."""

from __future__ import annotations

import asyncio
import json
from contextlib import suppress
from datetime import timedelta

import httpx
import pytest
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

from lybkov_auth import AuthConfig, LocalSession, OAuthTokens, SecretValue, UserContext
from lybkov_auth.adapters._bff import validate_return_url
from lybkov_auth.adapters.fastapi import FastAPIAuth
from lybkov_auth.exceptions import StateConflictError
from lybkov_auth.models.common import utcnow
from lybkov_auth.models.registration import RegistrationState
from lybkov_auth.storage.sqlalchemy import SQLAlchemyStorage
from tests.unit.conftest import AsyncRouterTransport, discovery_payload


def _cfg(issuer: str = "https://auth.example.test") -> AuthConfig:
    return AuthConfig(
        issuer=issuer,
        application_slug="ws-sse-app",
        application_name="WS SSE App",
        application_url="https://app.example.test",
        client_id="ws-client",
        client_secret=SecretValue("ws-secret-0123456789abcdef0123456789"),
        redirect_uri="https://app.example.test/auth/callback",
    )


def test_pre05_validate_return_url_rejects_backslash_and_control_chars() -> None:
    cfg = _cfg()
    assert validate_return_url("/dashboard", cfg) == "/dashboard"
    assert validate_return_url("/\\evil.com", cfg) == "/"
    assert validate_return_url("//evil.com", cfg) == "/"
    assert validate_return_url("/ok\r\nSet-Cookie: a=1", cfg) == "/"
    assert validate_return_url("/ok\x00", cfg) == "/"
    assert validate_return_url("https://evil.example/x", cfg) == "/"


def test_pre02_sqlalchemy_concurrent_save_and_begin_rotation(tmp_path) -> None:
    db_url = f"sqlite:///{tmp_path / 'sa.db'}"
    engine = create_engine(db_url)
    from sqlalchemy.orm import sessionmaker

    factory = sessionmaker(bind=engine, expire_on_commit=False)
    st = SQLAlchemyStorage(factory, namespace="ns1", encryption_key=b"k" * 32)
    st.metadata.create_all(engine)

    st.save(RegistrationState(app_id="a1", client_id="c1"))
    with pytest.raises(StateConflictError):
        st.save(RegistrationState(app_id="a1", client_id="c1"), expected_version=99)

    now = utcnow()
    sess = LocalSession(
        id="s-sa-1",
        csrf_token="csrf",
        user=UserContext(subject="sub-1", session_id="sid-1"),
        tokens=OAuthTokens(
            access_token="at-1",
            token_type="Bearer",
            expires_in=300,
            refresh_token="rt-1",
        ),
        created_at=now,
        expires_at=now + timedelta(minutes=10),
    )
    st.create(sess)
    from lybkov_auth.storage.interfaces import refresh_token_digest

    d = refresh_token_digest("rt-1")
    c1 = st.begin_rotation("s-sa-1", owner="w1", old_refresh_digest=d, lease_ttl_seconds=10.0)
    assert c1.status == "acquired"
    c2 = st.begin_rotation("s-sa-1", owner="w2", old_refresh_digest=d, lease_ttl_seconds=10.0)
    assert c2.status == "in_progress"
    engine.dispose()


def test_test05_and_pre04_websocket_real_asgi_lifecycle() -> None:
    state = {"mode": "allow"}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(200, json=discovery_payload(issuer="https://auth.example.test"))
        if request.url.path == "/oauth/jwks":
            return httpx.Response(200, json={"keys": []})
        if request.url.path == "/api/v1/access/validate":
            if state["mode"] == "allow":
                return httpx.Response(
                    200,
                    json={
                        "active": True,
                        "allowed": True,
                        "sub": "sub-ws-1",
                        "sid": "sid-ws-1",
                        "role": "user",
                        "permissions": ["items.read"],
                    },
                )
            if state["mode"] == "429":
                return httpx.Response(429, json={"error": "rate_limit"})
            return httpx.Response(200, json={"active": False, "allowed": False})
        return httpx.Response(404)

    cfg = _cfg()
    app = FastAPI()
    auth = FastAPIAuth(cfg, transport=AsyncRouterTransport(handler))
    auth.install(app)

    monitor_tasks: list[asyncio.Task[None]] = []

    @app.websocket("/ws")
    async def ws_endpoint(websocket: WebSocket) -> None:
        user, stop_event, task = await auth.accept_websocket(
            websocket,
            recheck_interval=0.1,
        )
        monitor_tasks.append(task)
        await websocket.send_text(json.dumps({"sub": user.subject}))
        try:
            await asyncio.sleep(0.25)
            if not stop_event.is_set():
                await websocket.send_text("tick")
            await asyncio.sleep(0.25)
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            stop_event.set()
            task.cancel()
            with suppress(Exception):
                await websocket.close(code=4401)

    with TestClient(app) as client:
        # 1. Anonymous rejected (4401)
        with pytest.raises(WebSocketDisconnect) as exc_anon:
            with client.websocket_connect("/ws"):
                pass
        assert exc_anon.value.code == 4401

        # 2. PRE-04: Invalid session cookie rejected cleanly with 4401
        client.cookies.set(cfg.cookie_name, "nonexistent-session-id")
        with pytest.raises(WebSocketDisconnect) as exc_bad_cookie:
            with client.websocket_connect("/ws"):
                pass
        assert exc_bad_cookie.value.code == 4401
        client.cookies.clear()

        # 3. Authorized connect -> receives initial payload, then revoked -> closes cleanly
        with client.websocket_connect(
            "/ws", headers={"Authorization": "Bearer valid-ws-token"}
        ) as ws:
            first = json.loads(ws.receive_text())
            assert first["sub"] == "sub-ws-1"
            state["mode"] = "revoke"
            with pytest.raises(WebSocketDisconnect):
                for _ in range(5):
                    ws.receive_text()

        assert monitor_tasks and monitor_tasks[-1].done()

        # 4. HTTP 429 during periodic check triggers Fail Closed disconnect
        state["mode"] = "allow"
        with client.websocket_connect(
            "/ws", headers={"Authorization": "Bearer valid-ws-token"}
        ) as ws:
            ws.receive_text()
            state["mode"] = "429"
            with pytest.raises(WebSocketDisconnect):
                for _ in range(5):
                    ws.receive_text()


def test_test05_sse_real_asgi_periodic_recheck_and_revoke() -> None:
    state = {"active": True}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(200, json=discovery_payload(issuer="https://auth.example.test"))
        if request.url.path == "/oauth/jwks":
            return httpx.Response(200, json={"keys": []})
        if request.url.path == "/api/v1/access/validate":
            if state["active"]:
                return httpx.Response(
                    200,
                    json={
                        "active": True,
                        "allowed": True,
                        "sub": "sub-sse-1",
                        "role": "user",
                    },
                )
            return httpx.Response(200, json={"active": False, "allowed": False})
        return httpx.Response(404)

    cfg = _cfg()
    app = FastAPI()
    auth = FastAPIAuth(cfg, transport=AsyncRouterTransport(handler))
    auth.install(app)

    @app.get("/sse")
    async def sse_endpoint(request: Request):
        token = request.headers.get("authorization", "").removeprefix("Bearer ").strip() or None
        await auth.core.ws_guard.check_connect(token)

        async def event_stream():
            yield "data: hello\n\n"
            for idx in range(10):
                await asyncio.sleep(0.08)
                try:
                    await auth.core.ws_guard.check_connect(token)
                except Exception:
                    break
                yield f"data: tick-{idx}\n\n"

        return StreamingResponse(event_stream(), media_type="text/event-stream")

    with TestClient(app) as client:
        # Anonymous SSE rejected
        r_anon = client.get("/sse")
        assert r_anon.status_code == 401

        # Authorized SSE stops sending events immediately once revoked
        with client.stream("GET", "/sse", headers={"Authorization": "Bearer sse-tok"}) as resp:
            assert resp.status_code == 200
            lines: list[str] = []
            for line in resp.iter_lines():
                if line:
                    lines.append(line)
                    if line == "data: hello":
                        state["active"] = False
            assert "data: hello" in lines
            assert len(lines) <= 2


def test_pre01_and_pre03_django_orm_rotation_and_consume() -> None:
    from pathlib import Path

    from django.core.management import call_command

    from lybkov_auth.models.session import AuthorizationRequest
    from lybkov_auth.storage.django_orm import DjangoORMStorage
    from lybkov_auth.storage.interfaces import refresh_token_digest
    from tests.unit.test_m6_django_and_drf import _ensure_django_configured

    _ensure_django_configured()
    call_command("migrate", "--run-syncdb", verbosity=0)

    store = DjangoORMStorage(namespace="pre01-pre03", encryption_key=b"k" * 32)
    now = utcnow()

    # PRE-03: OAuth PendingAuthorizationStore single-use consume
    req = AuthorizationRequest(
        state="st-pre03-1",
        nonce="n-pre03-1",
        code_verifier="v-pre03-1",
        code_challenge="ch-pre03-1",
        redirect_uri="https://app.example.test/auth/callback",
        scopes=("openid",),
        created_at=now,
        expires_at=now + timedelta(minutes=5),
    )
    store.put(req)
    consumed = store.consume("st-pre03-1")
    assert consumed is not None and consumed.state == "st-pre03-1"
    assert store.consume("st-pre03-1") is None

    # PRE-01: DjangoORMStorage SessionStore begin_rotation / abandon / complete
    sess = LocalSession(
        id="s-dj-rot-1",
        csrf_token="csrf-dj",
        user=UserContext(subject="sub-dj-1", session_id="sid-dj-1"),
        tokens=OAuthTokens(
            access_token="at-dj-1",
            token_type="Bearer",
            expires_in=300,
            refresh_token="rt-dj-1",
        ),
        created_at=now,
        expires_at=now + timedelta(minutes=10),
    )
    store.delete("s-dj-rot-1")
    store.create(sess)
    d1 = refresh_token_digest("rt-dj-1")
    c1 = store.begin_rotation(
        "s-dj-rot-1", owner="w1", old_refresh_digest=d1, lease_ttl_seconds=10.0
    )
    assert c1.status == "acquired"
    c2 = store.begin_rotation(
        "s-dj-rot-1", owner="w2", old_refresh_digest=d1, lease_ttl_seconds=10.0
    )
    assert c2.status == "in_progress"
    store.abandon_rotation("s-dj-rot-1", owner="w1")
    c3 = store.begin_rotation(
        "s-dj-rot-1", owner="w2", old_refresh_digest=d1, lease_ttl_seconds=10.0
    )
    assert c3.status == "acquired"

    updated = LocalSession(
        id=sess.id,
        csrf_token=sess.csrf_token,
        user=sess.user,
        tokens=OAuthTokens(
            access_token="at-dj-2",
            token_type="Bearer",
            expires_in=300,
            refresh_token="rt-dj-2",
        ),
        created_at=sess.created_at,
        expires_at=sess.expires_at,
        version=sess.version + 1,
    )
    assert (
        store.complete_rotation("s-dj-rot-1", owner="w2", old_refresh_digest=d1, updated=updated)
        is True
    )
    assert Path("data/creds.json.lock").exists() is False


def test_pre06_no_untracked_lock_artifacts(tmp_path) -> None:
    from pathlib import Path

    from lybkov_auth.models.registration import RegistrationState
    from lybkov_auth.storage.file import FileCredentialsStore

    assert not Path("data/creds.json.lock").exists()
    cred_path = tmp_path / "creds.json"
    fs = FileCredentialsStore(cred_path, encryption_key=b"f" * 32)
    fs.save(RegistrationState(app_id="a1", client_id="c1"))
    assert cred_path.exists()
