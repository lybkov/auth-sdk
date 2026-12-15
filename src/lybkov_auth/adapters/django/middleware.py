"""Django WSGI/ASGI AuthMiddleware."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from asgiref.sync import iscoroutinefunction, markcoroutinefunction

from ...exceptions import AuthError
from .client import get_django_async_auth, get_django_auth

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class AuthMiddleware:
    """Attach request.auth_user and request.auth_session for both WSGI and ASGI."""

    sync_capable = True
    async_capable = True

    def __init__(self, get_response: Callable[[Any], Any]) -> None:
        self.get_response = get_response
        self._is_async = iscoroutinefunction(get_response)
        if self._is_async:
            markcoroutinefunction(self)

    def __call__(self, request: Any) -> Any:
        if self._is_async:
            return self.__acall__(request)
        return self._sync_call(request)

    def _sync_call(self, request: Any) -> Any:
        request.auth_user = None
        request.auth_session = None
        auth = get_django_auth()
        sid = request.COOKIES.get(auth.config.cookie_name)
        if sid:
            try:
                verify_csrf = request.method.upper() in _MUTATING_METHODS
                csrf = request.headers.get(auth.config.csrf_header_name)
                session, decision = auth.sessions.authenticate(
                    sid, csrf_token=csrf, verify_csrf=verify_csrf
                )
                request.auth_session = session
                request.auth_user = decision.user
            except AuthError:
                pass
        else:
            hdr = request.headers.get("Authorization", "")
            if hdr.startswith("Bearer "):
                try:
                    decision = auth.access.require(hdr[7:].strip())
                    request.auth_user = decision.user
                except AuthError:
                    pass
        return self.get_response(request)

    async def __acall__(self, request: Any) -> Any:
        request.auth_user = None
        request.auth_session = None
        auth = get_django_async_auth()
        sid = request.COOKIES.get(auth.config.cookie_name)
        if sid:
            try:
                verify_csrf = request.method.upper() in _MUTATING_METHODS
                csrf = request.headers.get(auth.config.csrf_header_name)
                session, decision = await auth.sessions.authenticate(
                    sid, csrf_token=csrf, verify_csrf=verify_csrf
                )
                request.auth_session = session
                request.auth_user = decision.user
            except AuthError:
                pass
        else:
            hdr = request.headers.get("Authorization", "")
            if hdr.startswith("Bearer "):
                try:
                    decision = await auth.access.require(hdr[7:].strip())
                    request.auth_user = decision.user
                except AuthError:
                    pass
        return await self.get_response(request)
