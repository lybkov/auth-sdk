"""FastAPI adapter for lybkov-auth."""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from typing import Any

from ..._optional import require_optional

try:
    from fastapi import APIRouter, Request, Response, WebSocket
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import JSONResponse, RedirectResponse
except ImportError as exc:
    require_optional("fastapi", "fastapi")
    raise exc
from ...async_client import AsyncAuthClient
from ...config import AuthConfig
from ...data_deletion.service import DeletionHandler, ReadinessChecker
from ...exceptions import AuthenticationError, AuthError, PermissionDeniedError
from ...models.session import CookieSpec, LocalSession
from ...models.user import AccessDecision, UserContext
from ...permissions.guard import MAX_STREAM_RECHECK_SECONDS, WS_CLOSE_UNAUTHORIZED
from .._bff import (
    async_safe_registration_status,
    browser_authorization,
    error_payload,
    error_to_http_status,
    require_browser_authorization,
    user_profile_dict,
    validate_prompt,
    validate_return_url,
)

OnLoginHook = Callable[[UserContext, LocalSession], Awaitable[None] | None]
OnLogoutHook = Callable[[LocalSession | None], Awaitable[None] | None]


async def _invoke_hook(hook: Callable[..., Any] | None, *args: Any) -> None:
    if hook is None:
        return
    res = hook(*args)
    if inspect.isawaitable(res):
        await res


_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _set_cookie(response: Any, spec: CookieSpec) -> None:
    response.set_cookie(
        key=spec.name,
        value=spec.value,
        max_age=spec.max_age,
        path=spec.path,
        domain=spec.domain,
        secure=spec.secure,
        httponly=spec.httponly,
        samesite=spec.samesite,
    )


def _clear_cookie(response: Any, name: str, config: AuthConfig) -> None:
    response.delete_cookie(
        key=name,
        path=config.cookie_path,
        domain=config.cookie_domain,
    )


class FastAPIAuth:
    """FastAPI integration facade backed by AsyncAuthClient."""

    def __init__(
        self,
        config: AuthConfig,
        *,
        credentials_store: Any = None,
        session_store: Any = None,
        pending_store: Any = None,
        backchannel_store: Any = None,
        data_deletion_store: Any = None,
        lock: Any = None,
        transport: Any = None,
        on_login: OnLoginHook | None = None,
        on_logout: OnLogoutHook | None = None,
    ) -> None:
        require_optional("fastapi", "fastapi")
        self._on_login = on_login
        self._on_logout = on_logout
        self.core = AsyncAuthClient(
            config,
            credentials_store=credentials_store,
            session_store=session_store,
            pending_store=pending_store,
            backchannel_store=backchannel_store,
            data_deletion_store=data_deletion_store,
            lock=lock,
            transport=transport,
        )

    @property
    def config(self) -> AuthConfig:
        return self.core.config

    def data_deletion_handler(
        self,
        *,
        readiness_checker: ReadinessChecker | None = None,
    ) -> Callable[[DeletionHandler], DeletionHandler]:
        def _decorator(fn: DeletionHandler) -> DeletionHandler:
            self.core.data_deletion.register_handler(fn, readiness_checker=readiness_checker)
            return fn

        return _decorator

    def install(
        self,
        app: Any,
        *,
        prefix: str = "/auth",
        protect_by_default: bool = False,
        public_paths: tuple[str, ...] = ("/health", "/healthz", "/docs", "/openapi.json"),
        include_routes: bool = True,
        disabled_routes: tuple[str, ...] = (),
        cors_origins: tuple[str, ...] = (),
        on_login: OnLoginHook | None = None,
        on_logout: OnLogoutHook | None = None,
    ) -> None:
        if on_login is not None:
            self._on_login = on_login
        if on_logout is not None:
            self._on_logout = on_logout

        existing_lifespan = getattr(app.router, "lifespan_context", None)

        @asynccontextmanager
        async def _lifespan(target_app: Any) -> AsyncIterator[None]:
            try:
                await self.core.initialize(send_diagnostics=self.config.diagnostics_enabled)
            except AuthError:
                pass
            if existing_lifespan is not None:
                async with existing_lifespan(target_app):
                    yield
            else:
                yield
            await self.core.aclose()

        app.router.lifespan_context = _lifespan

        @app.exception_handler(AuthError)
        async def _auth_error_handler(_request: Any, exc: AuthError) -> Any:
            return JSONResponse(status_code=error_to_http_status(exc), content=error_payload(exc))

        if cors_origins:
            app.add_middleware(
                CORSMiddleware,
                allow_origins=list(cors_origins),
                allow_credentials=True,
                allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                allow_headers=["Authorization", "Content-Type", self.config.csrf_header_name],
            )

        clean_prefix = "/" + prefix.strip("/") if prefix.strip("/") else ""

        @app.middleware("http")
        async def _auth_middleware(request: Any, call_next: Callable[[Any], Any]) -> Any:
            request.state.auth_user = None
            request.state.auth_session = None
            request.state._auth_sync_cookies = None
            if protect_by_default:
                path = request.url.path
                is_public = (
                    path.startswith(f"{clean_prefix}/")
                    or path == clean_prefix
                    or any(
                        path == p or (p.endswith("*") and path.startswith(p[:-1]))
                        for p in public_paths
                    )
                )
                if not is_public:
                    try:
                        await self._authenticate_request(request)
                    except AuthError as exc:
                        return JSONResponse(
                            status_code=error_to_http_status(exc),
                            content=error_payload(exc),
                        )
            response = await call_next(request)
            sync_cookies = getattr(request.state, "_auth_sync_cookies", None)
            if sync_cookies:
                for spec in sync_cookies:
                    _set_cookie(response, spec)
            return response

        if include_routes:
            router = APIRouter(prefix=clean_prefix, tags=["auth"])
            disabled = set(disabled_routes)

            if "login" not in disabled:

                @router.get("/login")
                async def login(
                    return_to: str | None = None,
                    prompt: str | None = None,
                ) -> Any:
                    safe_return_to = validate_return_url(return_to, self.config)
                    safe_prompt = validate_prompt(prompt)
                    state, browser_cookie = browser_authorization(self.config)
                    url, _pending = await self.core.oauth.create_authorization_url(
                        state=state,
                        prompt=safe_prompt,
                        return_to=safe_return_to,
                    )
                    response = RedirectResponse(url=url, status_code=302)
                    _set_cookie(response, browser_cookie)
                    return response

            if "callback" not in disabled:

                @router.get("/callback")
                async def callback(
                    request: Request,
                    code: str,
                    state: str,
                    iss: str | None = None,
                    return_to: str | None = None,
                ) -> Any:
                    cookie_name = require_browser_authorization(self.config, state, request.cookies)
                    result = await self.core.oauth.exchange_code(code, state=state, iss=iss)
                    session = await self.core.sessions.create_session(result.tokens, result.user)
                    await _invoke_hook(self._on_login, result.user, session)
                    target = validate_return_url(return_to or result.return_to, self.config)
                    resp = RedirectResponse(url=target, status_code=302)
                    resp.delete_cookie(
                        cookie_name, path="/", secure=self.config.cookie_secure, samesite="lax"
                    )
                    sess_cookie, csrf_cookie = self.core.sessions.cookies(session)
                    _set_cookie(resp, sess_cookie)
                    _set_cookie(resp, csrf_cookie)
                    return resp

            if "logout" not in disabled:

                @router.post("/logout")
                async def logout(request: Request) -> Any:
                    sid = request.cookies.get(self.config.cookie_name)
                    session: LocalSession | None = None
                    if sid:
                        session = await self.core.sessions.get_session(sid)
                        csrf = request.headers.get(self.config.csrf_header_name)
                        if session is not None:
                            await self.core.sessions.authenticate(
                                sid, csrf_token=csrf, verify_csrf=True
                            )
                        await self.core.sessions.logout_local(sid)
                    await _invoke_hook(self._on_logout, session)
                    resp = JSONResponse({"logged_out": True})
                    _clear_cookie(resp, self.config.cookie_name, self.config)
                    _clear_cookie(resp, self.config.csrf_cookie_name, self.config)
                    return resp

            if "logout_global" not in disabled:

                @router.post("/logout/global")
                async def logout_global(request: Request) -> Any:
                    sid = request.cookies.get(self.config.cookie_name)
                    session: LocalSession | None = None
                    if sid:
                        session = await self.core.sessions.get_session(sid)
                        csrf = request.headers.get(self.config.csrf_header_name)
                        await self.core.sessions.authenticate(
                            sid, csrf_token=csrf, verify_csrf=True
                        )
                    logout_url = await self.core.sessions.logout_global(sid or "")
                    await _invoke_hook(self._on_logout, session)
                    resp = JSONResponse({"logout_url": logout_url})
                    _clear_cookie(resp, self.config.cookie_name, self.config)
                    _clear_cookie(resp, self.config.csrf_cookie_name, self.config)
                    return resp

            if "session" not in disabled:

                @router.get("/session")
                async def session_info(request: Request) -> Any:
                    session, decision = await self._authenticate_request(request, verify_csrf=False)
                    assert decision.user is not None
                    return {
                        "authenticated": True,
                        "expires_at": session.expires_at.isoformat() if session else None,
                        "user": user_profile_dict(decision.user),
                    }

            if "me" not in disabled:

                @router.get("/me")
                async def me(request: Request) -> Any:
                    session, decision = await self._authenticate_request(request, verify_csrf=False)
                    assert decision.user is not None
                    if session is not None:
                        try:
                            profile = await self.core.profile.get_profile(
                                session.tokens.access_token
                            )
                            merged = decision.user.with_profile(profile)
                            return user_profile_dict(merged)
                        except AuthError:
                            return user_profile_dict(decision.user)
                    return user_profile_dict(decision.user)

            if "avatar" not in disabled:

                @router.get("/avatar")
                async def avatar(request: Request) -> Any:
                    session, decision = await self._authenticate_request(request, verify_csrf=False)
                    assert decision.user is not None
                    if session is None:
                        raise AuthenticationError("Session required for avatar")
                    profile = await self.core.profile.get_profile(session.tokens.access_token)
                    pic = await self.core.profile.get_avatar(
                        session.tokens.access_token,
                        subject=profile.subject,
                        profile_version=profile.profile_version or 1,
                    )
                    return Response(
                        content=pic.content,
                        media_type=pic.content_type,
                        headers={
                            "Cache-Control": "no-store",
                            "X-Content-Type-Options": "nosniff",
                        },
                    )

            if "profile" not in disabled:

                @router.get("/profile")
                async def profile_redirect(return_to: str | None = None) -> Any:
                    safe_ret = validate_return_url(return_to, self.config)
                    return RedirectResponse(
                        url=self.core.profile.build_profile_url(return_to=safe_ret),
                        status_code=302,
                    )

            if "backchannel_logout" not in disabled:

                @router.post("/backchannel-logout")
                async def backchannel_logout(request: Request) -> Any:
                    form = await request.form()
                    logout_token = form.get("logout_token")
                    if not isinstance(logout_token, str):
                        raise AuthenticationError("Missing logout_token")
                    res = await self.core.backchannel.process(logout_token, self.core.sessions)
                    return {"status": res.status, "revoked_sessions": res.revoked_sessions}

            if "data_deletion" not in disabled:

                @router.post("/data-deletion")
                async def data_deletion_webhook(request: Request) -> Any:
                    body = await request.json()
                    return await self.core.data_deletion.handle_request(body)

            if "data_deletion_status" not in disabled:

                @router.get("/data-deletion/status")
                async def data_deletion_status() -> Any:
                    return {
                        "ready": self.core.data_deletion.has_handler,
                        "contract_version": "1.0",
                    }

            if "registration_status" not in disabled:

                @router.get("/registration/status")
                async def registration_status() -> Any:
                    return await async_safe_registration_status(self.core)

            app.include_router(router)

    async def _authenticate_request(
        self,
        request: Any,
        *,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
        required_roles: tuple[str, ...] = (),
        verify_csrf: bool | None = None,
    ) -> tuple[LocalSession | None, AccessDecision]:
        sid = request.cookies.get(self.config.cookie_name)
        if sid:
            should_csrf = (
                verify_csrf
                if verify_csrf is not None
                else request.method.upper() in _MUTATING_METHODS
            )
            csrf = request.headers.get(self.config.csrf_header_name)
            existing = await self.core.sessions.get_session(sid)
            initial_expires_at = existing.expires_at
            initial_generation = existing.token_generation
            session, decision = await self.core.sessions.authenticate(
                sid,
                required_scopes=required_scopes,
                required_permissions=required_permissions,
                required_roles=required_roles,
                csrf_token=csrf,
                verify_csrf=should_csrf,
            )
            if (
                session.expires_at != initial_expires_at
                or session.token_generation != initial_generation
            ):
                request.state._auth_sync_cookies = self.core.sessions.cookies(session)
            request.state.auth_user = decision.user
            request.state.auth_session = session
            return session, decision

        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
            decision = await self.core.access.require(
                token,
                required_scopes=required_scopes,
                required_permissions=required_permissions,
                required_roles=required_roles,
            )
            request.state.auth_user = decision.user
            request.state.auth_session = None
            return None, decision

        raise AuthenticationError("Authentication required")

    async def require_user(self, request: Request) -> UserContext:
        _, decision = await self._authenticate_request(request)
        assert decision.user is not None
        return decision.user

    async def optional_user(self, request: Request) -> UserContext | None:
        try:
            _, decision = await self._authenticate_request(request)
            return decision.user
        except AuthenticationError:
            return None

    def require_permission(self, permission: str) -> Callable[[Request], Any]:
        async def _dep(request: Request) -> UserContext:
            _, decision = await self._authenticate_request(
                request, required_permissions=(permission,)
            )
            assert decision.user is not None
            return decision.user

        return _dep

    def require_all_permissions(self, *permissions: str) -> Callable[[Request], Any]:
        async def _dep(request: Request) -> UserContext:
            _, decision = await self._authenticate_request(
                request, required_permissions=permissions
            )
            assert decision.user is not None
            return decision.user

        return _dep

    def require_role(self, *roles: str) -> Callable[[Request], Any]:
        async def _dep(request: Request) -> UserContext:
            _, decision = await self._authenticate_request(request, required_roles=roles)
            assert decision.user is not None
            return decision.user

        return _dep

    async def accept_websocket(
        self,
        websocket: WebSocket,
        *,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
        required_roles: tuple[str, ...] = (),
        recheck_interval: float = MAX_STREAM_RECHECK_SECONDS,
    ) -> tuple[UserContext, asyncio.Event, asyncio.Task[None]]:
        """Validate WebSocket access BEFORE accept(), then monitor every <=5s."""
        token: str | None = None
        sid = websocket.cookies.get(self.config.cookie_name)
        try:
            if sid:
                session = await self.core.sessions.get_session(sid)
                token = session.tokens.access_token
            elif websocket.headers.get("authorization", "").startswith("Bearer "):
                token = websocket.headers["authorization"][7:].strip()

            decision = await self.core.ws_guard.check_connect(
                token,
                required_scopes=required_scopes,
                required_permissions=required_permissions,
                required_roles=required_roles,
            )
        except (AuthenticationError, PermissionDeniedError, AuthError):
            await websocket.close(code=WS_CLOSE_UNAUTHORIZED)
            raise

        await websocket.accept()
        stop_event = asyncio.Event()

        async def _token_provider() -> str | None:
            if sid:
                s = await self.core.sessions.get_session(sid)
                return s.tokens.access_token
            return str(token) if token is not None else None

        async def _on_revoke(_exc: AuthError) -> None:
            stop_event.set()
            with suppress(Exception):
                await websocket.close(code=WS_CLOSE_UNAUTHORIZED)

        task = asyncio.create_task(
            self.core.ws_guard.monitor_loop(
                _token_provider,
                _on_revoke,
                interval_seconds=recheck_interval,
                stop_event=stop_event,
                required_scopes=required_scopes,
                required_permissions=required_permissions,
                required_roles=required_roles,
            )
        )
        assert decision.user is not None
        return decision.user, stop_event, task
