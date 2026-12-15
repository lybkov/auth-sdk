"""Django REST Framework Authentication class for lybkov-auth."""

from __future__ import annotations

from typing import Any

from rest_framework import exceptions as drf_exceptions
from rest_framework.authentication import BaseAuthentication

from ...exceptions import (
    AuthenticationError,
    AuthError,
    AuthUnavailableError,
    PermissionDeniedError,
)
from ...models.user import UserContext
from ..django.client import get_django_auth

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class AuthUnavailableAPIException(drf_exceptions.APIException):
    status_code = 503
    default_detail = "Authentication service unavailable."
    default_code = "auth_unavailable"


class AuthPrincipal:
    """DRF request.user wrapper exposing UserContext & RBAC helpers."""

    is_authenticated = True
    is_anonymous = False

    def __init__(self, context: UserContext) -> None:
        self.context = context
        self.subject = context.subject
        self.issuer = context.issuer
        self.name = context.name
        self.email = context.email
        self.email_verified = context.email_verified
        self.picture = context.picture
        self.role = context.role
        self.roles = context.roles
        self.permissions = context.permissions
        self.profile_version = context.profile_version
        self.updated_at = context.updated_at
        self.profile_url = context.profile_url

    def has_role(self, role_name: str) -> bool:
        return self.context.has_role(role_name)

    def has_permission(self, permission: str) -> bool:
        return self.context.has_permission(permission)

    def has_all_permissions(self, *permissions: str) -> bool:
        return self.context.has_all_permissions(*permissions)

    def has_any_permission(self, *permissions: str) -> bool:
        return self.context.has_any_permission(*permissions)


def _raise_drf_error(exc: AuthError) -> None:
    if isinstance(exc, PermissionDeniedError):
        raise drf_exceptions.PermissionDenied(detail=str(exc), code=exc.code) from exc
    if isinstance(exc, AuthUnavailableError):
        raise AuthUnavailableAPIException(detail=str(exc), code=exc.code) from exc
    if isinstance(exc, AuthenticationError):
        raise drf_exceptions.AuthenticationFailed(detail=str(exc), code=exc.code) from exc
    raise AuthUnavailableAPIException(detail=str(exc), code=exc.code) from exc


class AuthAuthentication(BaseAuthentication):
    """Fail-closed DRF Authentication supporting HttpOnly session cookies (with CSRF) and Bearer."""

    def authenticate(self, request: Any) -> tuple[AuthPrincipal, Any] | None:
        auth = get_django_auth()
        django_request = getattr(request, "_request", request)
        sid = django_request.COOKIES.get(auth.config.cookie_name)
        if sid:
            verify_csrf = django_request.method.upper() in _MUTATING_METHODS
            csrf = django_request.headers.get(auth.config.csrf_header_name)
            try:
                session, decision = auth.sessions.authenticate(
                    sid, csrf_token=csrf, verify_csrf=verify_csrf
                )
            except AuthError as exc:
                _raise_drf_error(exc)
            assert decision.user is not None
            django_request.auth_session = session
            django_request.auth_user = decision.user
            return AuthPrincipal(decision.user), decision

        hdr = django_request.headers.get("Authorization", "")
        if hdr.startswith("Bearer "):
            token = hdr[7:].strip()
            try:
                decision = auth.access.require(token)
            except AuthError as exc:
                _raise_drf_error(exc)
            assert decision.user is not None
            django_request.auth_session = None
            django_request.auth_user = decision.user
            return AuthPrincipal(decision.user), decision

        return None

    def authenticate_header(self, request: Any) -> str:
        return 'Bearer realm="lybkov-auth"'
