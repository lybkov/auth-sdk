"""Django view decorators and CBV mixins (sync & async, Fail Closed)."""

from __future__ import annotations

import functools
from collections.abc import Callable
from typing import Any

from asgiref.sync import iscoroutinefunction

from django.http import JsonResponse

from ...exceptions import AuthenticationError, AuthError
from .._bff import error_payload, error_to_http_status
from .client import get_django_async_auth, get_django_auth

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _authenticate_sync(
    request: Any,
    *,
    required_permissions: tuple[str, ...] = (),
    required_roles: tuple[str, ...] = (),
) -> None:
    auth = get_django_auth()
    sid = request.COOKIES.get(auth.config.cookie_name)
    if sid:
        verify_csrf = request.method.upper() in _MUTATING_METHODS
        csrf = request.headers.get(auth.config.csrf_header_name)
        session, decision = auth.sessions.authenticate(
            sid,
            required_permissions=required_permissions,
            required_roles=required_roles,
            csrf_token=csrf,
            verify_csrf=verify_csrf,
        )
        request.auth_session = session
        request.auth_user = decision.user
        return
    hdr = request.headers.get("Authorization", "")
    if hdr.startswith("Bearer "):
        decision = auth.access.require(
            hdr[7:].strip(),
            required_permissions=required_permissions,
            required_roles=required_roles,
        )
        request.auth_session = None
        request.auth_user = decision.user
        return
    raise AuthenticationError("Authentication required")


async def _authenticate_async(
    request: Any,
    *,
    required_permissions: tuple[str, ...] = (),
    required_roles: tuple[str, ...] = (),
) -> None:
    auth = get_django_async_auth()
    sid = request.COOKIES.get(auth.config.cookie_name)
    if sid:
        verify_csrf = request.method.upper() in _MUTATING_METHODS
        csrf = request.headers.get(auth.config.csrf_header_name)
        session, decision = await auth.sessions.authenticate(
            sid,
            required_permissions=required_permissions,
            required_roles=required_roles,
            csrf_token=csrf,
            verify_csrf=verify_csrf,
        )
        request.auth_session = session
        request.auth_user = decision.user
        return
    hdr = request.headers.get("Authorization", "")
    if hdr.startswith("Bearer "):
        decision = await auth.access.require(
            hdr[7:].strip(),
            required_permissions=required_permissions,
            required_roles=required_roles,
        )
        request.auth_session = None
        request.auth_user = decision.user
        return
    raise AuthenticationError("Authentication required")


def _wrap_view(
    view_func: Callable[..., Any],
    *,
    required_permissions: tuple[str, ...] = (),
    required_roles: tuple[str, ...] = (),
) -> Callable[..., Any]:
    if iscoroutinefunction(view_func):

        @functools.wraps(view_func)
        async def _async_wrapper(request: Any, *args: Any, **kwargs: Any) -> Any:
            try:
                await _authenticate_async(
                    request,
                    required_permissions=required_permissions,
                    required_roles=required_roles,
                )
            except AuthError as exc:
                return JsonResponse(error_payload(exc), status=error_to_http_status(exc))
            return await view_func(request, *args, **kwargs)

        return _async_wrapper

    @functools.wraps(view_func)
    def _sync_wrapper(request: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            _authenticate_sync(
                request,
                required_permissions=required_permissions,
                required_roles=required_roles,
            )
        except AuthError as exc:
            return JsonResponse(error_payload(exc), status=error_to_http_status(exc))
        return view_func(request, *args, **kwargs)

    return _sync_wrapper


def auth_required(view_func: Callable[..., Any]) -> Callable[..., Any]:
    """Require an active online-validated Auth session or Bearer token."""
    return _wrap_view(view_func)


def permission_required(*permissions: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Require specific Auth permissions (checked online)."""

    def _decorator(view_func: Callable[..., Any]) -> Callable[..., Any]:
        return _wrap_view(view_func, required_permissions=permissions)

    return _decorator


def role_required(*roles: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Require one of the specified application roles (checked online)."""

    def _decorator(view_func: Callable[..., Any]) -> Callable[..., Any]:
        return _wrap_view(view_func, required_roles=roles)

    return _decorator


class AuthRequiredMixin:
    """Class-based view mixin enforcing online Auth validation."""

    required_permissions: tuple[str, ...] = ()
    required_roles: tuple[str, ...] = ()

    def dispatch(self, request: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            _authenticate_sync(
                request,
                required_permissions=self.required_permissions,
                required_roles=self.required_roles,
            )
        except AuthError as exc:
            return JsonResponse(error_payload(exc), status=error_to_http_status(exc))
        return super().dispatch(request, *args, **kwargs)  # type: ignore[misc]
