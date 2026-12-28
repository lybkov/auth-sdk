"""Unit tests for R00.1 Foundation readiness requirements."""

from __future__ import annotations

import tomllib
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from lybkov_auth import (
    AsyncAuthClient,
    AsyncSQLAlchemyStorage,
    AuthorizationRequest,
    __version__,
    check_contract_compatibility,
)
from lybkov_auth.adapters._bff import validate_prompt, validate_return_url
from lybkov_auth.adapters.fastapi import FastAPIAuth
from lybkov_auth.diagnostics.service import SDK_VERSION
from lybkov_auth.discovery import SUPPORTED_INTEGRATION_CONTRACT_MINOR
from lybkov_auth.exceptions import StateError
from lybkov_auth.models.common import utcnow
from lybkov_auth.models.registration import RegistrationState
from lybkov_auth.models.session import LocalSession
from lybkov_auth.models.tokens import OAuthTokens
from lybkov_auth.models.user import UserContext
from tests.unit.conftest import (
    TEST_ISSUER,
    AsyncRouterTransport,
    KeyRing,
    discovery_payload,
    json_response,
    make_config,
    make_id_token,
)


def test_r00_1_01_sdk_version_consistency() -> None:
    pyproject = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    assert __version__ == pyproject["project"]["version"]
    assert SDK_VERSION == __version__
    cfg = make_config()
    assert cfg.user_agent == f"lybkov-auth/{__version__}"
    assert "psycopg" not in str(pyproject["project"]["optional-dependencies"]["sqlalchemy"])


def test_r00_1_02_integration_contract_1_4() -> None:
    assert SUPPORTED_INTEGRATION_CONTRACT_MINOR == 4
    client = AsyncAuthClient(make_config())
    report = client.diagnostics.build_report()
    assert report.integration_contract_version == "1.6"
    assert client.diagnostics.well_known_payload()["minimum_integration_contract_version"] == "1.4"
    assert report.sdk is not None
    assert report.sdk.version == __version__

    full = check_contract_compatibility(
        discovery_payload(auth_integration_contract_version="1.4"), TEST_ISSUER
    )
    assert full.status == "full"

    partial = check_contract_compatibility(
        discovery_payload(auth_integration_contract_version="1.3"), TEST_ISSUER
    )
    assert partial.status == "partial"


def test_r00_1_06_validate_return_url_and_prompt() -> None:
    cfg = make_config(application_url="https://app.example.test")
    assert validate_return_url("/dashboard?tab=1", cfg) == "/dashboard?tab=1"
    assert validate_return_url("https://app.example.test/ok", cfg) == "https://app.example.test/ok"
    for evil in (
        None,
        "",
        "   ",
        "//evil.com",
        "///evil.com",
        "/\\evil.com",
        "\\@evil.com",
        "https://evil.com/phish",
        "javascript:alert(1)",
        "https://user@app.example.test/x",
        "/bad\nheader",
        "relative-without-slash",
    ):
        assert validate_return_url(evil, cfg) == "/"

    assert validate_prompt("login") == "login"
    assert validate_prompt("none") == "none"
    assert validate_prompt("login consent") == "login consent"
    assert validate_prompt("none login") is None
    assert validate_prompt("invalid_value") is None


def test_r00_1_04_05_17_fastapi_return_to_prompt_and_hooks(keyring: KeyRing) -> None:
    login_events: list[str] = []
    logout_events: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return json_response(200, discovery_payload())
        if request.url.path == "/oauth/jwks":
            return json_response(200, keyring.jwks())
        if request.url.path == "/oauth/token":
            id_tok = make_id_token(keyring, nonce=_captured_nonce["value"])
            return json_response(
                200,
                {
                    "access_token": "acc-1",
                    "refresh_token": "ref-1",
                    "id_token": id_tok,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
            )
        if request.url.path == "/api/v1/access/validate":
            return json_response(
                200,
                {
                    "allowed": True,
                    "active": True,
                    "sub": "550e8400-e29b-41d4-a716-446655440000",
                    "iss": TEST_ISSUER,
                    "roles": ["owner"],
                    "permissions": ["app.manage"],
                    "session_id": "22222222-2222-2222-2222-222222222222",
                    "session_expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
                },
            )
        if request.url.path == "/oauth/revoke":
            return httpx.Response(204)
        return json_response(404, {})

    _captured_nonce: dict[str, str] = {"value": ""}

    cfg = make_config(cookie_secure=False, access_mode="owner-only")
    assert cfg.access_mode == "owner_only"

    auth = FastAPIAuth(
        cfg,
        transport=AsyncRouterTransport(handler),
        on_login=lambda user, _sess: login_events.append(user.subject),
        on_logout=lambda sess: logout_events.append(sess.id if sess else None),
    )
    app = FastAPI()
    auth.install(app)

    @app.get("/owner-only")
    async def owner_only_route(
        _user: Any = auth.require_role("owner"),
    ) -> dict[str, bool]:
        return {"ok": True}

    with TestClient(app) as client:
        resp = client.get(
            "/auth/login",
            params={"return_to": "/settings?panel=security", "prompt": "login"},
            follow_redirects=False,
        )
        assert resp.status_code == 302
        parsed = urlsplit(resp.headers["location"])
        qs = parse_qs(parsed.query)
        assert qs["prompt"] == ["login"]
        assert qs["code_challenge_method"] == ["S256"]
        state = qs["state"][0]
        _captured_nonce["value"] = qs["nonce"][0]

        cb = client.get(
            "/auth/callback",
            params={"code": "auth-code-1", "state": state, "iss": TEST_ISSUER},
            follow_redirects=False,
        )
        assert cb.status_code == 302, cb.text
        assert cb.headers["location"] == "/settings?panel=security"
        assert login_events == ["550e8400-e29b-41d4-a716-446655440000"]

        owner_resp = client.get("/owner-only")
        assert owner_resp.status_code == 200
        assert owner_resp.json() == {"ok": True}

        csrf = cb.cookies.get(cfg.csrf_cookie_name)
        assert csrf
        out = client.post("/auth/logout", headers={cfg.csrf_header_name: csrf})
        assert out.status_code == 200
        assert len(logout_events) == 1
        assert logout_events[0] is not None


async def test_r00_1_07_async_sqlalchemy_storage_full_coverage(tmp_path: Path) -> None:
    sa_ext = pytest.importorskip("sqlalchemy.ext.asyncio")
    pytest.importorskip("aiosqlite")

    db_path = tmp_path / "async_sdk.db"
    engine = sa_ext.create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    factory = sa_ext.async_sessionmaker(engine, expire_on_commit=False)

    storage = AsyncSQLAlchemyStorage(factory, namespace="foundation-test", encryption_key=b"f" * 32)
    await storage.create_tables(engine)

    # 1. AsyncPendingAuthorizationStore
    now = utcnow()
    pending = AuthorizationRequest(
        state="state-1",
        nonce="nonce-1",
        code_verifier="v" * 48,
        code_challenge="c" * 43,
        redirect_uri="https://app.example.test/auth/callback",
        scopes=("openid", "profile"),
        created_at=now,
        expires_at=now + timedelta(minutes=5),
        return_to="/workspace",
    )
    await storage.put(pending)
    with pytest.raises(StateError):
        await storage.put(pending)
    consumed = await storage.consume("state-1")
    assert consumed is not None
    assert consumed.return_to == "/workspace"
    assert await storage.consume("state-1") is None

    # 2. AsyncBackChannelOperationStore
    assert await storage.begin("jti-1", now + timedelta(minutes=5)) == "started"
    assert await storage.begin("jti-1", now + timedelta(minutes=5)) == "in_progress"
    await storage.complete("jti-1")
    assert await storage.begin("jti-1", now + timedelta(minutes=5)) == "completed"
    assert await storage.begin("jti-2", now + timedelta(minutes=5)) == "started"
    await storage.abandon("jti-2")
    assert await storage.begin("jti-2", now + timedelta(minutes=5)) == "started"

    # 3. AsyncDataDeletionStore
    assert await storage.consume_jti("del-jti-1", now + timedelta(minutes=5)) is True
    assert await storage.consume_jti("del-jti-1", now + timedelta(minutes=5)) is False
    await storage.save_receipt("req-1", {"status": "deleted", "items": 3})
    assert await storage.get_receipt("req-1") == {"status": "deleted", "items": 3}

    # 4. AsyncDistributedLock
    assert await storage.acquire("lock-1", "owner-a", 30.0) is True
    assert await storage.acquire("lock-1", "owner-b", 30.0) is False
    assert await storage.release("lock-1", "owner-b") is False
    assert await storage.release("lock-1", "owner-a") is True
    assert await storage.acquire("lock-1", "owner-b", 30.0) is True

    # 5. AsyncCredentialsStore + AsyncAuthClient
    cred_store = storage.credentials_store()
    await cred_store.save(
        RegistrationState(
            app_id="foundation-demo",
            client_id="cid-async",
            client_secret=make_config().client_secret,
            status="approved",
        )
    )
    loaded = await cred_store.load()
    assert loaded is not None
    assert loaded.client_id == "cid-async"

    def disc_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return json_response(200, discovery_payload())
        return json_response(404, {})

    async with AsyncAuthClient(
        make_config(client_id=None, client_secret=None, application_slug="foundation-demo"),
        credentials_store=cred_store,
        session_store=storage,
        pending_store=storage,
        backchannel_store=storage,
        data_deletion_store=storage,
        lock=storage,
        transport=AsyncRouterTransport(disc_handler),
    ) as client:
        report = await client.initialize()
        assert report.status == "full"
        assert client.config.client_id == "cid-async"

    # 6. AsyncSessionStore basic roundtrip
    sess = LocalSession(
        id="sess-async-1",
        csrf_token="csrf-1",
        user=UserContext(subject="sub-1", issuer=TEST_ISSUER),
        tokens=OAuthTokens(
            access_token="acc",
            token_type="Bearer",
            refresh_token="ref",
            expires_in=3600,
        ),
        created_at=now,
        expires_at=now + timedelta(hours=1),
    )
    await storage.create(sess)
    got = await storage.get("sess-async-1")
    assert got is not None
    assert got.user.subject == "sub-1"

    await engine.dispose()
