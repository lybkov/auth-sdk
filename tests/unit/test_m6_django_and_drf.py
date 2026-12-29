"""Tests for Django and DRF adapters + DjangoORMStorage (D01-D20, DR01-DR15, S08-S10)."""

from __future__ import annotations

import sys
import types
from datetime import timedelta
from typing import Any

import django
import httpx
import pytest
from django.conf import settings
from django.core.management import call_command
from django.http import JsonResponse
from django.test import AsyncClient, Client
from django.urls import include, path

from lybkov_auth import OAuthTokens, RegistrationState, UserContext
from lybkov_auth.models.common import utcnow
from tests.unit.conftest import (
    TEST_ISSUER,
    AsyncRouterTransport,
    KeyRing,
    RouterTransport,
    discovery_payload,
    json_response,
)


def _ensure_django_configured() -> None:
    if not settings.configured:
        settings.configure(
            SECRET_KEY="test-django-secret-key-not-for-prod",
            DEBUG=True,
            ALLOWED_HOSTS=["*"],
            DATABASES={
                "default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"},
            },
            INSTALLED_APPS=[
                "django.contrib.auth",
                "django.contrib.contenttypes",
                "django.contrib.sessions",
                "rest_framework",
                "lybkov_auth.adapters.django",
            ],
            MIDDLEWARE=[
                "django.contrib.sessions.middleware.SessionMiddleware",
                "django.contrib.auth.middleware.AuthenticationMiddleware",
                "lybkov_auth.adapters.django.AuthMiddleware",
            ],
            AUTHENTICATION_BACKENDS=[
                "lybkov_auth.adapters.django.AuthBackend",
                "django.contrib.auth.backends.ModelBackend",
            ],
            REST_FRAMEWORK={
                "DEFAULT_AUTHENTICATION_CLASSES": [
                    "lybkov_auth.adapters.drf.AuthAuthentication",
                ],
                "DEFAULT_PERMISSION_CLASSES": [
                    "lybkov_auth.adapters.drf.IsAuthAuthenticated",
                ],
                "EXCEPTION_HANDLER": "lybkov_auth.adapters.drf.auth_exception_handler",
            },
            LYBKOV_AUTH={
                "ISSUER": TEST_ISSUER,
                "APPLICATION_SLUG": "dj-app",
                "APPLICATION_NAME": "Django App",
                "APPLICATION_URL": "https://app.example.test",
                "CLIENT_ID": "client-123",
                "CLIENT_SECRET": "secret-123",
                "REDIRECT_URI": "https://app.example.test/auth/callback",
                "COOKIE_SECURE": False,
            },
            ROOT_URLCONF="tests.unit.django_test_urls",
        )
        django.setup()


_ensure_django_configured()

from django.views import View
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.viewsets import ViewSet

from lybkov_auth.adapters.django import (
    AuthBackend,
    AuthRequiredMixin,
    auth_required,
    get_django_async_auth,
    get_django_auth,
    permission_required,
    reset_django_auth,
    role_required,
)
from lybkov_auth.adapters.drf import (
    HasAuthPermission,
    HasAuthRole,
    IsAuthAuthenticated,
)
from lybkov_auth.storage import DjangoORMStorage


@auth_required
def dj_fbv(request: Any) -> JsonResponse:
    return JsonResponse({"sub": request.auth_user.subject})


@permission_required("items.read")
async def dj_async_fbv(request: Any) -> JsonResponse:
    return JsonResponse({"sub": request.auth_user.subject})


@role_required("administrator")
def dj_role_fbv(request: Any) -> JsonResponse:
    return JsonResponse({"role_ok": True})


class DjCbv(AuthRequiredMixin, View):
    required_permissions = ("items.read",)

    def get(self, request: Any) -> JsonResponse:
        return JsonResponse({"cbv": True})


class DrfProfileView(APIView):
    def get(self, request: Any) -> Response:
        return Response({"sub": request.user.subject})


class DrfItemsViewSet(ViewSet):
    permission_classes = [IsAuthAuthenticated, HasAuthPermission]
    auth_permissions_by_action = {"list": "items.read", "create": "items.write"}

    def list(self, request: Any) -> Response:
        return Response({"items": []})

    def create(self, request: Any) -> Response:
        return Response({"created": True}, status=201)


class DrfRoleView(APIView):
    permission_classes = [IsAuthAuthenticated, HasAuthRole]
    auth_role = "administrator"

    def get(self, request: Any) -> Response:
        return Response({"admin": True})


class DrfPublicView(APIView):
    permission_classes = [AllowAny]

    def get(self, request: Any) -> Response:
        return Response({"public": True})


# Register dynamic ROOT_URLCONF module
_url_mod = types.ModuleType("tests.unit.django_test_urls")
_url_mod.urlpatterns = [  # type: ignore[attr-defined]
    path("auth/", include("lybkov_auth.adapters.django.urls")),
    path("dj/fbv", dj_fbv),
    path("dj/async", dj_async_fbv),
    path("dj/role", dj_role_fbv),
    path("dj/cbv", DjCbv.as_view()),
    path("drf/profile", DrfProfileView.as_view()),
    path("drf/items", DrfItemsViewSet.as_view({"get": "list", "post": "create"})),
    path("drf/role", DrfRoleView.as_view()),
    path("drf/public", DrfPublicView.as_view()),
]
sys.modules["tests.unit.django_test_urls"] = _url_mod


@pytest.fixture(scope="module", autouse=True)
def _migrate_django_db() -> None:
    call_command("migrate", verbosity=0)


def test_django_and_drf_adapters_and_orm_storage(keyring: KeyRing) -> None:
    mode = {"access": "ok"}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return json_response(200, discovery_payload())
        if request.url.path == "/oauth/jwks":
            return json_response(200, keyring.jwks())
        if request.url.path == "/api/v1/access/validate":
            if mode["access"] == "429":
                return json_response(429, {"error": "rate_limited"})
            if mode["access"] == "403":
                return json_response(
                    200,
                    {
                        "active": True,
                        "allowed": False,
                        "sub": "550e8400-e29b-41d4-a716-446655440000",
                        "scopes": ["openid"],
                        "permissions": [],
                        "roles": ["owner"],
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
                    "roles": ["owner", "administrator"],
                    "session_id": "22222222-2222-2222-2222-222222222222",
                    "session_expires_at": (utcnow() + timedelta(hours=1)).isoformat(),
                },
            )
        return json_response(404, {})

    reset_django_auth()
    orm_store = DjangoORMStorage(using="default", encryption_key=b"d" * 32)
    auth = get_django_auth(transport=RouterTransport(handler), session_store=orm_store)
    get_django_async_auth(transport=RouterTransport(handler))

    # S08-S10: DjangoORMStorage credentials + session + lock
    orm_store.save(RegistrationState(app_id="dj-app", client_id="client-123"))
    assert orm_store.load() is not None
    assert orm_store.acquire("lk", "own-1", 5.0) is True
    assert orm_store.release("lk", "own-1") is True

    # D13 & D20: AuthBackend maps by (issuer, sub) and NEVER grants is_superuser/is_staff for owner
    backend = AuthBackend()
    local_user = backend.authenticate(
        None,
        auth_user=UserContext(
            subject="550e8400-e29b-41d4-a716-446655440000",
            issuer=TEST_ISSUER,
            email="owner@example.test",
            roles=("owner",),
        ),
    )
    assert local_user is not None
    assert local_user.is_superuser is False
    assert local_user.is_staff is False

    # Create session cookie for client tests
    sess = auth.sessions.create_session(
        OAuthTokens(access_token="at-dj-1", token_type="Bearer", expires_in=300)
    )
    c = Client()
    c.cookies[auth.config.cookie_name] = sess.id

    # Django FBV, CBV, Role, BFF
    assert c.get("/dj/fbv").status_code == 200
    assert c.get("/dj/cbv").status_code == 200
    assert c.get("/dj/role").status_code == 200
    assert c.get("/auth/session").status_code == 200
    assert c.get("/auth/registration/status").status_code == 200

    # DR12 / D16: 429 -> 503 Fail Closed
    auth.access.invalidate_all()
    mode["access"] = "429"
    assert c.get("/dj/fbv").status_code == 503
    assert c.get("/drf/profile").status_code == 503
    reset_django_auth()


@pytest.mark.asyncio
async def test_django_async_view_d10(keyring: KeyRing) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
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
        return json_response(404, {})

    reset_django_auth()
    get_django_async_auth(transport=AsyncRouterTransport(handler))
    ac = AsyncClient()
    assert (
        await ac.get("/dj/async", headers={"Authorization": "Bearer at-dj-1"})
    ).status_code == 200
    reset_django_auth()
