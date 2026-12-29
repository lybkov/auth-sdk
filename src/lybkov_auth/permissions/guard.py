"""Framework-independent WebSocket and SSE access guard (check on connect + <=5s recheck)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable

from ..exceptions import AuthenticationError, AuthError
from ..models.user import AccessDecision
from .access import AccessValidator, AsyncAccessValidator

MAX_STREAM_RECHECK_SECONDS = 5.0
WS_CLOSE_UNAUTHORIZED = 4401


def _effective_interval(interval_seconds: float) -> float:
    if interval_seconds <= 0:
        return MAX_STREAM_RECHECK_SECONDS
    return min(interval_seconds, MAX_STREAM_RECHECK_SECONDS)


class WebSocketSSEGuard:
    """Synchronous WebSocket/SSE guard: validates before accept and every <=5s."""

    def __init__(self, validator: AccessValidator) -> None:
        self._validator = validator

    def check_connect(
        self,
        token: str | None,
        *,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
        required_roles: tuple[str, ...] = (),
    ) -> AccessDecision:
        if not token:
            raise AuthenticationError("Anonymous WebSocket/SSE connections are forbidden")
        return self._validator.require(
            token,
            required_scopes=required_scopes,
            required_permissions=required_permissions,
            required_roles=required_roles,
            use_cache=False,
        )

    def check_active(
        self,
        token: str | None,
        *,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
        required_roles: tuple[str, ...] = (),
    ) -> AccessDecision:
        return self.check_connect(
            token,
            required_scopes=required_scopes,
            required_permissions=required_permissions,
            required_roles=required_roles,
        )

    def monitor_loop(
        self,
        token_provider: Callable[[], str | None],
        on_revoke: Callable[[AuthError], None],
        *,
        interval_seconds: float = MAX_STREAM_RECHECK_SECONDS,
        stop_event: Callable[[], bool] | None = None,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
        required_roles: tuple[str, ...] = (),
    ) -> None:
        step = _effective_interval(interval_seconds)
        while stop_event is None or not stop_event():
            time.sleep(step)
            if stop_event is not None and stop_event():
                break
            try:
                self.check_active(
                    token_provider(),
                    required_scopes=required_scopes,
                    required_permissions=required_permissions,
                    required_roles=required_roles,
                )
            except AuthError as exc:
                on_revoke(exc)
                break


class AsyncWebSocketSSEGuard:
    """Asynchronous WebSocket/SSE guard: validates before accept and every <=5s."""

    def __init__(self, validator: AsyncAccessValidator) -> None:
        self._validator = validator

    async def check_connect(
        self,
        token: str | None,
        *,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
        required_roles: tuple[str, ...] = (),
    ) -> AccessDecision:
        if not token:
            raise AuthenticationError("Anonymous WebSocket/SSE connections are forbidden")
        return await self._validator.require(
            token,
            required_scopes=required_scopes,
            required_permissions=required_permissions,
            required_roles=required_roles,
            use_cache=False,
        )

    async def check_active(
        self,
        token: str | None,
        *,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
        required_roles: tuple[str, ...] = (),
    ) -> AccessDecision:
        return await self.check_connect(
            token,
            required_scopes=required_scopes,
            required_permissions=required_permissions,
            required_roles=required_roles,
        )

    async def monitor_loop(
        self,
        token_provider: Callable[[], str | Awaitable[str | None] | None],
        on_revoke: Callable[[AuthError], Awaitable[None] | None],
        *,
        interval_seconds: float = MAX_STREAM_RECHECK_SECONDS,
        stop_event: asyncio.Event | None = None,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
        required_roles: tuple[str, ...] = (),
    ) -> None:
        step = _effective_interval(interval_seconds)
        while stop_event is None or not stop_event.is_set():
            await asyncio.sleep(step)
            if stop_event is not None and stop_event.is_set():
                break
            try:
                tok = token_provider()
                if asyncio.iscoroutine(tok) or isinstance(tok, Awaitable):
                    token = await tok
                else:
                    token = tok
                await self.check_active(
                    token,
                    required_scopes=required_scopes,
                    required_permissions=required_permissions,
                    required_roles=required_roles,
                )
            except AuthError as exc:
                res = on_revoke(exc)
                if isinstance(res, Awaitable):
                    await res
                break
