"""Full real-Auth M4.1 integration tests for M6.1 (TEST-01, TEST-02, TEST-04)."""

from __future__ import annotations

import multiprocessing
import os
from datetime import timedelta
from uuid import uuid4

import pytest

from lybkov_auth import (
    AuthClient,
    AuthConfig,
    AuthenticationError,
    LocalSession,
    OAuthTokens,
    RedisSessionStore,
    SecretValue,
    UserContext,
)
from lybkov_auth.models.common import utcnow

REAL_AUTH_ISSUER = os.getenv("LYBKOV_TEST_ISSUER", "")
REAL_REDIS_URL = os.getenv("LYBKOV_TEST_REDIS_URL", "")
REAL_CLIENT_ID = os.getenv("LYBKOV_TEST_CLIENT_ID", "")
REAL_CLIENT_SECRET = os.getenv("LYBKOV_TEST_CLIENT_SECRET", "")
REAL_ACCESS_TOKEN = os.getenv("LYBKOV_TEST_ACCESS_TOKEN", "")
REAL_REFRESH_TOKEN = os.getenv("LYBKOV_TEST_REFRESH_TOKEN", "")
REAL_REFRESH_TOKEN_CRASH = os.getenv("LYBKOV_TEST_REFRESH_TOKEN_CRASH", "")
REAL_USER_ID = os.getenv("LYBKOV_TEST_USER_ID", "")
REAL_APP_SESSION_ID = os.getenv("LYBKOV_TEST_APP_SESSION_ID", "")


def _cfg(issuer: str) -> AuthConfig:
    return AuthConfig(
        issuer=issuer,
        application_slug="m61-real-app",
        application_name="M61 Real App",
        application_url="http://127.0.0.1:18000",
        application_version="0.2.1",
        client_id=REAL_CLIENT_ID,
        client_secret=SecretValue(REAL_CLIENT_SECRET),
        redirect_uri="http://127.0.0.1:18000/callback",
        scopes=("openid", "profile", "email", "offline_access"),
        verify_tls=False,
        cookie_secure=False,
        allow_private_network=True,
        diagnostics_enabled=False,
        timeout=1.0,
        refresh_lock_ttl_seconds=1.5,
        refresh_lock_wait_seconds=4.0,
    )


def _concurrent_refresh_worker(
    issuer: str,
    redis_url: str,
    client_id: str,
    client_secret: str,
    sess_id: str,
    barrier,
    q,
) -> None:
    cfg = AuthConfig(
        issuer=issuer,
        application_slug="m61-real-app",
        application_name="M61 Real App",
        application_url="http://127.0.0.1:18000",
        application_version="0.2.1",
        client_id=client_id,
        client_secret=SecretValue(client_secret),
        redirect_uri="http://127.0.0.1:18000/callback",
        scopes=("openid", "profile", "email", "offline_access"),
        verify_tls=False,
        cookie_secure=False,
        allow_private_network=True,
        diagnostics_enabled=False,
        timeout=1.0,
        refresh_lock_ttl_seconds=1.5,
        refresh_lock_wait_seconds=6.0,
    )
    store = RedisSessionStore(redis_url, config=cfg)
    try:
        with AuthClient(cfg, session_store=store) as auth:
            barrier.wait(timeout=10)
            tok = auth.sessions.authenticate(sess_id)[0].tokens.access_token
            q.put(("ok", tok))
    except Exception as exc:
        q.put(("err", repr(exc)))
    finally:
        store.close()


def _crash_after_server_rotation_worker(
    issuer: str,
    redis_url: str,
    client_id: str,
    client_secret: str,
    sess_id: str,
) -> None:
    cfg = AuthConfig(
        issuer=issuer,
        application_slug="m61-real-app",
        application_name="M61 Real App",
        application_url="http://127.0.0.1:18000",
        application_version="0.2.1",
        client_id=client_id,
        client_secret=SecretValue(client_secret),
        redirect_uri="http://127.0.0.1:18000/callback",
        scopes=("openid", "profile", "email", "offline_access"),
        verify_tls=False,
        cookie_secure=False,
        allow_private_network=True,
        diagnostics_enabled=False,
        timeout=1.0,
        refresh_lock_ttl_seconds=1.5,
    )
    store = RedisSessionStore(redis_url, config=cfg)
    with AuthClient(cfg, session_store=store) as auth:
        orig_complete = store.complete_rotation

        def crash_complete(*args, **kwargs):
            # Simulate process SIGKILL right after Auth rotated the token, before local save
            os._exit(99)

        store.complete_rotation = crash_complete  # type: ignore[method-assign]
        try:
            auth.sessions.authenticate(sess_id)
        finally:
            store.complete_rotation = orig_complete  # type: ignore[method-assign]


@pytest.mark.integration
def test_m61_concurrent_real_oauth_refresh_test02() -> None:
    if not (REAL_AUTH_ISSUER and REAL_REDIS_URL and REAL_REFRESH_TOKEN):
        pytest.skip("Real Auth refresh env not configured")

    cfg = _cfg(REAL_AUTH_ISSUER)
    store = RedisSessionStore(REAL_REDIS_URL, config=cfg)
    sess_id = f"m61-conc-{uuid4().hex}"
    now = utcnow()
    try:
        sess = LocalSession(
            id=sess_id,
            csrf_token="csrf-conc",
            user=UserContext(
                subject=REAL_USER_ID or "user-1",
                session_id=REAL_APP_SESSION_ID or "asess-1",
                session_expires_at=now + timedelta(hours=1),
            ),
            tokens=OAuthTokens(
                access_token="expired-access-token",
                token_type="Bearer",
                expires_in=1,
                refresh_token=REAL_REFRESH_TOKEN,
            ),
            created_at=now - timedelta(minutes=10),
            expires_at=now + timedelta(hours=1),
        )
        store.create(sess)

        ctx = multiprocessing.get_context("spawn")
        n_workers = 6
        barrier = ctx.Barrier(n_workers)
        q = ctx.Queue()
        procs = [
            ctx.Process(
                target=_concurrent_refresh_worker,
                args=(
                    REAL_AUTH_ISSUER,
                    REAL_REDIS_URL,
                    REAL_CLIENT_ID,
                    REAL_CLIENT_SECRET,
                    sess_id,
                    barrier,
                    q,
                ),
            )
            for _ in range(n_workers)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=20)
            assert p.exitcode == 0

        results = [q.get(timeout=2) for _ in range(n_workers)]
        assert all(kind == "ok" for kind, _ in results), results
        tokens = {tok for _, tok in results}
        assert len(tokens) == 1
        new_tok = next(iter(tokens))
        assert new_tok != "expired-access-token"
    finally:
        store.delete(sess_id)
        store.close()


@pytest.mark.integration
def test_m61_crash_during_real_refresh_test01() -> None:
    if not (REAL_AUTH_ISSUER and REAL_REDIS_URL and REAL_REFRESH_TOKEN_CRASH):
        pytest.skip("Real Auth crash refresh env not configured")

    cfg = _cfg(REAL_AUTH_ISSUER)
    store = RedisSessionStore(REAL_REDIS_URL, config=cfg)
    sess_id = f"m61-crash-{uuid4().hex}"
    now = utcnow()
    try:
        sess = LocalSession(
            id=sess_id,
            csrf_token="csrf-crash",
            user=UserContext(
                subject=REAL_USER_ID or "user-1",
                session_id=REAL_APP_SESSION_ID or "asess-1",
                session_expires_at=now + timedelta(hours=1),
            ),
            tokens=OAuthTokens(
                access_token="expired-access-token",
                token_type="Bearer",
                expires_in=1,
                refresh_token=REAL_REFRESH_TOKEN_CRASH,
            ),
            created_at=now - timedelta(minutes=10),
            expires_at=now + timedelta(hours=1),
        )
        store.create(sess)

        # Spawn worker that crashes after Auth M4.1 rotates the single-use refresh token
        ctx = multiprocessing.get_context("spawn")
        p = ctx.Process(
            target=_crash_after_server_rotation_worker,
            args=(
                REAL_AUTH_ISSUER,
                REAL_REDIS_URL,
                REAL_CLIENT_ID,
                REAL_CLIENT_SECRET,
                sess_id,
            ),
        )
        p.start()
        p.join(timeout=15)
        assert p.exitcode == 99

        # Local session remained intact (no partial write)
        persisted = store.get(sess_id)
        assert persisted is not None
        assert persisted.tokens.refresh_token == REAL_REFRESH_TOKEN_CRASH

        # Wait for rotation lease TTL (~1.5s) to expire; Auth M4.1 rejects reused single-use RT
        # (objective server protocol limitation: lost rotated token cannot be re-fetched)
        import time

        time.sleep(1.7)
        with AuthClient(cfg, session_store=store) as auth:
            with pytest.raises(AuthenticationError):
                auth.sessions.authenticate(sess_id)
    finally:
        store.delete(sess_id)
        store.close()


@pytest.mark.integration
def test_m61_drf_adapter_with_real_auth_m4_1_test04() -> None:
    if not (REAL_AUTH_ISSUER and REAL_ACCESS_TOKEN):
        pytest.skip("Real Auth DRF env not configured")

    import django
    from django.conf import settings as dj_settings

    if not dj_settings.configured:
        dj_settings.configure(
            SECRET_KEY="m61-drf-test-secret",
            INSTALLED_APPS=[
                "django.contrib.auth",
                "django.contrib.contenttypes",
                "rest_framework",
            ],
            DATABASES={
                "default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}
            },
            LYBKOV_AUTH={
                "ISSUER": REAL_AUTH_ISSUER,
                "APPLICATION_SLUG": "m61-drf-real",
                "APPLICATION_NAME": "M61 DRF Real",
                "APPLICATION_URL": "http://127.0.0.1:18000",
                "CLIENT_ID": REAL_CLIENT_ID,
                "CLIENT_SECRET": REAL_CLIENT_SECRET,
                "REDIRECT_URI": "http://127.0.0.1:18000/callback",
                "VERIFY_TLS": False,
                "COOKIE_SECURE": False,
                "ALLOW_PRIVATE_NETWORK": True,
                "DIAGNOSTICS_ENABLED": False,
            },
        )
        django.setup()

    from rest_framework.decorators import api_view, authentication_classes, permission_classes
    from rest_framework.response import Response
    from rest_framework.test import APIRequestFactory

    from lybkov_auth.adapters.drf import (
        AuthAuthentication,
        HasAuthPermission,
        IsAuthAuthenticated,
    )

    @api_view(["GET"])
    @authentication_classes([AuthAuthentication])
    @permission_classes([IsAuthAuthenticated])
    def profile_view(request):
        return Response({"sub": request.auth_user.subject})

    @api_view(["GET"])
    @authentication_classes([AuthAuthentication])
    @permission_classes([IsAuthAuthenticated, HasAuthPermission])
    def admin_view(request):
        return Response({"ok": True})

    admin_view.view_class.auth_permission = "admin.write"  # type: ignore[attr-defined]

    factory = APIRequestFactory()
    # 1. Valid real Auth M4.1 token -> 200 OK
    req_ok = factory.get("/api/me", HTTP_AUTHORIZATION=f"Bearer {REAL_ACCESS_TOKEN}")
    resp_ok = profile_view(req_ok)
    assert resp_ok.status_code == 200
    assert resp_ok.data["sub"] == REAL_USER_ID

    # 2. Invalid token -> 401
    req_bad = factory.get("/api/me", HTTP_AUTHORIZATION="Bearer invalid-xyz")
    resp_bad = profile_view(req_bad)
    assert resp_bad.status_code in (401, 403)

    # 3. Missing permission -> 403
    req_forb = factory.get("/api/admin", HTTP_AUTHORIZATION=f"Bearer {REAL_ACCESS_TOKEN}")
    resp_forb = admin_view(req_forb)
    assert resp_forb.status_code == 403


@pytest.mark.integration
def test_m62_django_and_registration_intent_real_auth() -> None:
    if not (REAL_AUTH_ISSUER and REAL_ACCESS_TOKEN):
        pytest.skip("Real Auth Django/Registration env not configured")

    import django
    from django.conf import settings as dj_settings
    from django.http import JsonResponse
    from django.test import RequestFactory

    if not dj_settings.configured:
        dj_settings.configure(
            SECRET_KEY="m62-django-test-secret",
            INSTALLED_APPS=["django.contrib.auth", "django.contrib.contenttypes"],
            DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
        )
        django.setup()

    dj_settings.LYBKOV_AUTH = {
        "ISSUER": REAL_AUTH_ISSUER,
        "APPLICATION_SLUG": "m62-dj-real",
        "APPLICATION_NAME": "M62 Django Real",
        "APPLICATION_URL": "http://127.0.0.1:18000",
        "CLIENT_ID": REAL_CLIENT_ID,
        "CLIENT_SECRET": REAL_CLIENT_SECRET,
        "REDIRECT_URI": "http://127.0.0.1:18000/callback",
        "VERIFY_TLS": False,
        "COOKIE_SECURE": False,
        "ALLOW_PRIVATE_NETWORK": True,
        "DIAGNOSTICS_ENABLED": False,
    }

    from lybkov_auth.adapters.django import AuthMiddleware, auth_required, permission_required

    @auth_required
    def me_view(request):
        return JsonResponse({"sub": request.auth_user.subject})

    @permission_required("admin.write")
    def admin_view(request):
        return JsonResponse({"ok": True})

    mw_me = AuthMiddleware(me_view)
    mw_admin = AuthMiddleware(admin_view)
    rf = RequestFactory()

    # 1. Valid real Auth M4.1 token -> 200
    r_ok = rf.get("/me", HTTP_AUTHORIZATION=f"Bearer {REAL_ACCESS_TOKEN}")
    r_ok.session = {}  # type: ignore[attr-defined]
    resp_ok = mw_me(r_ok)
    assert resp_ok.status_code == 200

    # 2. Invalid token -> 401
    r_bad = rf.get("/me", HTTP_AUTHORIZATION="Bearer invalid-dj-tok")
    r_bad.session = {}  # type: ignore[attr-defined]
    assert mw_me(r_bad).status_code == 401

    # 3. Missing permission -> 403
    r_forb = rf.get("/admin", HTTP_AUTHORIZATION=f"Bearer {REAL_ACCESS_TOKEN}")
    r_forb.session = {}  # type: ignore[attr-defined]
    assert mw_admin(r_forb).status_code == 403

    # 4. Real Browser Connect Intent registration against Auth M4.1
    reg_cfg = AuthConfig(
        issuer=REAL_AUTH_ISSUER,
        application_slug=f"m62-intent-{uuid4().hex[:8]}",
        application_name="M62 Intent App",
        application_url="http://127.0.0.1:18000",
        redirect_uri="http://127.0.0.1:18000/callback",
        verify_tls=False,
        cookie_secure=False,
        allow_private_network=True,
        diagnostics_enabled=False,
    )
    with AuthClient(reg_cfg) as reg_client:
        intent = reg_client.registration.prepare_connect_intent(
            verification_method="admin_manual"
        )
        assert intent.intent_id
        assert intent.authorize_url.startswith(REAL_AUTH_ISSUER)
