"""Server-side session management, CSRF, fixation protection, and coordinated refresh."""

from __future__ import annotations

import asyncio
import hmac
import logging
import secrets
import time
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

import httpx

from ..config import AuthConfig
from ..exceptions import (
    AuthenticationError,
    AuthError,
    AuthUnavailableError,
    ClientConfigurationError,
    CSRFError,
    OAuthFlowError,
    RateLimitError,
    SessionExpiredError,
    SessionNotFoundError,
    SessionRotationConflictError,
)
from ..models.common import utcnow
from ..models.session import CookieSpec, LocalSession
from ..models.tokens import OAuthTokens
from ..models.user import AccessDecision, UserContext
from ..oauth.client import AsyncOAuthClient, OAuthClient
from ..permissions.access import AccessValidator, AsyncAccessValidator
from ..storage.interfaces import AsyncSessionStore, SessionStore, refresh_token_digest
from .recovery import (
    REFRESH_RECOVERY_PROTOCOL_VERSION,
    build_recovery_proof,
    can_sign_recovery_proof,
    new_operation_id,
    retry_delay_seconds,
    store_supports_refresh_recovery,
)

if TYPE_CHECKING:
    from ..profile.client import AsyncProfileService, ProfileService

ACCESS_REFRESH_SKEW_SECONDS = 5.0
_log = logging.getLogger("lybkov_auth.sessions")


def _new_id() -> str:
    return secrets.token_urlsafe(32)


def _invalidate_validator(
    validator: object,
    *,
    token: str | None = None,
    subject: str | None = None,
    session_id: str | None = None,
    issuer: str | None = None,
) -> None:
    fn = getattr(validator, "invalidate", None)
    if callable(fn):
        fn(token, subject=subject, session_id=session_id, issuer=issuer)


def _absolute_expiry(config: AuthConfig, user: UserContext, now: datetime) -> datetime:
    if user.session_expires_at is None:
        raise AuthenticationError("Central session expiry is missing")
    if user.session_expires_at.tzinfo is None:
        raise AuthenticationError("Central session expiry must be timezone-aware")
    if user.session_expires_at <= now:
        raise SessionExpiredError("Central session already expired")
    candidates = [
        now + timedelta(seconds=config.local_session_ttl_seconds),
        user.session_expires_at,
    ]
    if config.local_session_idle_ttl_seconds is not None:
        candidates.append(now + timedelta(seconds=config.local_session_idle_ttl_seconds))
    return min(candidates)


def _recompute_expiry(
    config: AuthConfig,
    session: LocalSession,
    user: UserContext,
    now: datetime,
) -> datetime:
    """Recompute session expiry bounded by absolute TTL and central policy."""
    absolute_cap = session.created_at + timedelta(seconds=config.local_session_ttl_seconds)
    candidates = [absolute_cap]
    if user.session_expires_at is not None:
        candidates.append(user.session_expires_at)
    if config.local_session_idle_ttl_seconds is not None:
        candidates.append(now + timedelta(seconds=config.local_session_idle_ttl_seconds))
    return min(candidates)


def _build_session(
    config: AuthConfig,
    tokens: OAuthTokens,
    user: UserContext,
    *,
    now: datetime | None = None,
) -> LocalSession:
    moment = now or utcnow()
    expires = _absolute_expiry(config, user, moment)
    return LocalSession(
        id=_new_id(),
        csrf_token=_new_id(),
        user=user,
        tokens=tokens,
        created_at=moment,
        expires_at=expires,
        version=1,
    )


def _access_needs_refresh(session: LocalSession, now: datetime | None = None) -> bool:
    moment = now or utcnow()
    return session.tokens.expires_at <= moment + timedelta(seconds=ACCESS_REFRESH_SKEW_SECONDS)


def _build_cookies(config: AuthConfig, session: LocalSession) -> tuple[CookieSpec, CookieSpec]:
    max_age = max(1, int((session.expires_at - utcnow()).total_seconds()))
    session_cookie = CookieSpec(
        name=config.cookie_name,
        value=session.id,
        max_age=max_age,
        secure=config.cookie_secure,
        httponly=True,
        samesite=config.cookie_samesite,
        path=config.cookie_path,
        domain=config.cookie_domain,
    )
    csrf_cookie = CookieSpec(
        name=config.csrf_cookie_name,
        value=session.csrf_token,
        max_age=max_age,
        secure=config.cookie_secure,
        httponly=False,
        samesite=config.cookie_samesite,
        path=config.cookie_path,
        domain=config.cookie_domain,
    )
    return session_cookie, csrf_cookie


def _verify_csrf(session: LocalSession, presented: str | None) -> None:
    if not presented or not hmac.compare_digest(session.csrf_token, presented):
        raise CSRFError("CSRF token missing or invalid")


def _with_user(
    config: AuthConfig,
    session: LocalSession,
    user: UserContext,
    *,
    now: datetime | None = None,
) -> LocalSession:
    moment = now or utcnow()
    merged_user = user.with_profile(session.user)
    expires = _recompute_expiry(config, session, merged_user, moment)
    return LocalSession(
        id=session.id,
        csrf_token=session.csrf_token,
        user=merged_user,
        tokens=session.tokens,
        created_at=session.created_at,
        expires_at=expires,
        version=session.version + 1,
        token_generation=session.token_generation,
    )


def _with_tokens(
    config: AuthConfig,
    session: LocalSession,
    tokens: OAuthTokens,
    *,
    now: datetime | None = None,
) -> LocalSession:
    moment = now or utcnow()
    merged_tokens = OAuthTokens(
        access_token=tokens.access_token,
        token_type=tokens.token_type,
        expires_in=tokens.expires_in,
        refresh_token=tokens.refresh_token or session.tokens.refresh_token,
        scopes=tokens.scopes or session.tokens.scopes,
        id_token=tokens.id_token or session.tokens.id_token,
        obtained_at=tokens.obtained_at,
    )
    expires = _recompute_expiry(config, session, session.user, moment)
    return LocalSession(
        id=session.id,
        csrf_token=session.csrf_token,
        user=session.user,
        tokens=merged_tokens,
        created_at=session.created_at,
        expires_at=expires,
        version=session.version + 1,
        token_generation=session.token_generation + 1,
    )


class SessionManager:
    """Synchronous server-side Session Manager with coordinated Refresh Token Rotation."""

    def __init__(
        self,
        config: AuthConfig,
        store: SessionStore,
        validator: AccessValidator,
        oauth: OAuthClient,
        *,
        profile: ProfileService | None = None,
    ) -> None:
        self.config = config
        self._store = store
        self._validator = validator
        self._oauth = oauth
        self._profile = profile

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    def create_session(
        self,
        tokens: OAuthTokens,
        user: UserContext | None = None,
    ) -> LocalSession:
        resolved_user = user
        if resolved_user is None or resolved_user.session_expires_at is None:
            decision = self._validator.require(tokens.access_token)
            assert decision.user is not None
            resolved_user = (
                decision.user.with_profile(resolved_user)
                if resolved_user is not None
                else decision.user
            )
        if self._profile is not None and resolved_user.picture is None:
            try:
                profile_user = self._profile.get_profile(tokens.access_token)
                if resolved_user.issuer is None or profile_user.issuer == resolved_user.issuer:
                    resolved_user = resolved_user.with_profile(profile_user)
            except (AuthError, httpx.HTTPError, OSError) as exc:
                _log.warning("session.profile_fetch_failed error=%s", type(exc).__name__)
        session = _build_session(self.config, tokens, resolved_user)
        self._store.create(session)
        _log.info(
            "session.created expires_at=%s",
            session.expires_at.isoformat(),
        )
        return session

    def update_user(self, session_id: str, user: UserContext) -> LocalSession | None:
        """Persist fresh profile attributes (e.g. picture) into an existing session."""
        session = self._store.get(session_id)
        if session is None or session.is_expired():
            return None
        merged = (
            session.user.with_profile(user)
            if session.user.issuer is None or user.issuer == session.user.issuer
            else user
        )
        expires = _recompute_expiry(self.config, session, merged, utcnow())
        updated = LocalSession(
            id=session.id,
            csrf_token=session.csrf_token,
            user=merged,
            tokens=session.tokens,
            created_at=session.created_at,
            expires_at=expires,
            version=session.version + 1,
            token_generation=session.token_generation,
        )
        try:
            self._store.replace(updated, expected_version=session.version)
        except (SessionNotFoundError, SessionRotationConflictError):
            return self._store.get(session_id)
        return updated

    def get_session(self, session_id: str) -> LocalSession:
        session = self._store.get(session_id)
        if session is None:
            _log.info("session.not_found")
            raise SessionNotFoundError("Session not found")
        if session.is_expired():
            self._store.delete(session_id)
            _log.info("session.deleted reason=expired")
            raise SessionExpiredError("Session expired")
        return session

    def cookies(self, session: LocalSession) -> tuple[CookieSpec, CookieSpec]:
        return _build_cookies(self.config, session)

    def _plan_recovery(self) -> str | None:
        if not store_supports_refresh_recovery(self._store) or not can_sign_recovery_proof(
            self.config
        ):
            return None
        fn = getattr(self._oauth, "supports_refresh_recovery", None)
        if not callable(fn) or not fn():
            return None
        return new_operation_id()

    def _execute_refresh(
        self, current: LocalSession, *, owner: str, operation_id: str | None
    ) -> OAuthTokens:
        assert current.tokens.refresh_token is not None
        if operation_id is None:
            try:
                return self._oauth.refresh_tokens(current.tokens.refresh_token)
            except ClientConfigurationError:
                _log.error(
                    "session.refresh_failed reason=invalid_client subject=%s", current.user.subject
                )
                self._store.abandon_rotation(current.id, owner=owner)
                raise
            except OAuthFlowError:
                _log.warning(
                    "session.deleted reason=oauth_flow_error subject=%s", current.user.subject
                )
                self._store.abandon_rotation(current.id, owner=owner)
                self._store.delete(current.id)
                raise SessionExpiredError("Refresh token rejected or revoked") from None
            except (AuthUnavailableError, RateLimitError):
                _log.warning(
                    "session.refresh_failed reason=unavailable subject=%s", current.user.subject
                )
                self._store.abandon_rotation(current.id, owner=owner)
                raise

        max_attempts = max(1, int(self.config.refresh_recovery_max_attempts))
        for attempt in range(max_attempts):
            proof_jwt, _ = build_recovery_proof(
                self.config,
                operation_id=operation_id,
                refresh_token=current.tokens.refresh_token,
            )
            try:
                return self._oauth.refresh_tokens(
                    current.tokens.refresh_token,
                    idempotency_key=operation_id,
                    recovery_proof=proof_jwt,
                )
            except ClientConfigurationError:
                _log.error(
                    "session.refresh_failed reason=invalid_client subject=%s", current.user.subject
                )
                self._store.abandon_rotation(current.id, owner=owner)
                raise
            except OAuthFlowError:
                _log.warning(
                    "session.deleted reason=oauth_flow_error subject=%s", current.user.subject
                )
                self._store.abandon_rotation(current.id, owner=owner)
                self._store.delete(current.id)
                raise SessionExpiredError("Refresh token rejected or revoked") from None
            except (AuthUnavailableError, RateLimitError) as exc:
                if attempt + 1 >= max_attempts:
                    _log.warning(
                        "session.refresh_failed reason=recovery_exhausted subject=%s",
                        current.user.subject,
                    )
                    # Keep RotationRecord (with operation_id) for recovery on restart.
                    raise
                time.sleep(retry_delay_seconds(self.config, attempt, exc))
        raise AuthUnavailableError("Refresh recovery exhausted retries")

    def _coordinate_refresh(self, session: LocalSession) -> LocalSession:
        if not session.tokens.refresh_token:
            raise SessionExpiredError("Access token expired and no refresh token is available")
        old_digest = refresh_token_digest(session.tokens.refresh_token)
        owner = _new_id()
        planned_op_id = self._plan_recovery()
        deadline = time.monotonic() + self.config.refresh_lock_wait_seconds

        while True:
            claim = self._store.begin_rotation(
                session.id,
                owner=owner,
                old_refresh_digest=old_digest,
                lease_ttl_seconds=self.config.refresh_lock_ttl_seconds,
                operation_id=planned_op_id,
                source_generation=session.token_generation,
                protocol_version=REFRESH_RECOVERY_PROTOCOL_VERSION,
            )
            if claim.status == "missing":
                raise SessionNotFoundError("Session missing during refresh")
            if claim.status == "completed" and claim.session is not None:
                return claim.session
            if claim.status == "stale" and claim.session is not None:
                return claim.session
            if claim.status == "acquired":
                current = claim.session or session
                effective_op_id = (
                    claim.record.operation_id if claim.record is not None else planned_op_id
                )
                new_tokens = self._execute_refresh(
                    current, owner=owner, operation_id=effective_op_id
                )
                updated = _with_tokens(self.config, current, new_tokens)
                ok = self._store.complete_rotation(
                    current.id,
                    owner=owner,
                    old_refresh_digest=old_digest,
                    updated=updated,
                )
                _invalidate_validator(
                    self._validator,
                    token=current.tokens.access_token,
                    session_id=current.id,
                    issuer=self.config.issuer,
                )
                if not ok:
                    latest = self._store.get(current.id)
                    if latest is not None and latest.version > current.version:
                        return latest
                    raise SessionRotationConflictError("Failed to commit token rotation")
                return updated
            if time.monotonic() >= deadline:
                raise SessionRotationConflictError("Timed out waiting for concurrent token refresh")
            time.sleep(self.config.refresh_lock_poll_seconds)

    def authenticate(
        self,
        session_id: str,
        *,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
        required_roles: tuple[str, ...] = (),
        csrf_token: str | None = None,
        verify_csrf: bool = False,
    ) -> tuple[LocalSession, AccessDecision]:
        session = self.get_session(session_id)
        if verify_csrf:
            _verify_csrf(session, csrf_token)

        refreshed = False
        if _access_needs_refresh(session) and session.tokens.refresh_token:
            session = self._coordinate_refresh(session)
            refreshed = True
            if _access_needs_refresh(session) and session.tokens.refresh_token:
                # Recovered Access Token already expired; refresh with new generation.
                session = self._coordinate_refresh(session)

        try:
            decision = self._validator.require(
                session.tokens.access_token,
                required_scopes=required_scopes,
                required_permissions=required_permissions,
                required_roles=required_roles,
                session_id=session.id,
            )
        except AuthenticationError:
            _invalidate_validator(
                self._validator,
                token=session.tokens.access_token,
                session_id=session.id,
                issuer=self.config.issuer,
            )
            if refreshed or not session.tokens.refresh_token:
                self._store.delete(session.id)
                raise
            session = self._coordinate_refresh(session)
            try:
                decision = self._validator.require(
                    session.tokens.access_token,
                    required_scopes=required_scopes,
                    required_permissions=required_permissions,
                    required_roles=required_roles,
                    session_id=session.id,
                )
            except AuthenticationError:
                _invalidate_validator(
                    self._validator,
                    token=session.tokens.access_token,
                    session_id=session.id,
                    issuer=self.config.issuer,
                )
                _log.warning("session.deleted reason=post_refresh_401")
                self._store.delete(session.id)
                raise

        assert decision.user is not None
        updated = _with_user(self.config, session, decision.user)
        if updated.is_expired():
            self._store.delete(session.id)
            _log.info("session.deleted reason=central_expired")
            raise SessionExpiredError("Session expired")
        self._store.replace(updated, expected_version=session.version)
        if refreshed:
            _log.info(
                "session.refreshed subject=%s token_generation=%s",
                updated.user.subject,
                updated.token_generation,
            )
        return updated, decision

    def logout_local(self, session_id: str) -> None:
        session = self._store.get(session_id)
        if session is not None:
            _invalidate_validator(
                self._validator,
                token=session.tokens.access_token,
                subject=session.user.subject,
                session_id=session.id,
                issuer=session.user.issuer or self.config.issuer,
            )
            self._store.delete(session_id)
            _log.info("session.deleted reason=logout_local")
            if session.tokens.refresh_token:
                self._oauth.revoke_token(
                    session.tokens.refresh_token, token_type_hint="refresh_token"
                )

    def logout_global(
        self,
        session_id: str,
        *,
        post_logout_redirect_uri: str | None = None,
        state: str | None = None,
    ) -> str:
        session = self._store.get(session_id)
        id_token_hint = session.tokens.id_token if session is not None else None
        if session is not None:
            _invalidate_validator(
                self._validator,
                token=session.tokens.access_token,
                subject=session.user.subject,
                session_id=session.id,
                issuer=session.user.issuer or self.config.issuer,
            )
            self._store.delete(session_id)
            _log.info("session.deleted reason=logout_global")
        return self._oauth.build_logout_url(
            id_token_hint=id_token_hint,
            post_logout_redirect_uri=post_logout_redirect_uri,
            state=state,
        )

    def revoke_matching(self, subject: str | None, sid: str | None) -> int:
        _invalidate_validator(
            self._validator,
            subject=subject,
            session_id=sid,
            issuer=self.config.issuer,
        )
        count = self._store.revoke_matching(subject, sid)
        _log.info("session.deleted reason=revoke_matching count=%s", count)
        return count


class AsyncSessionManager:
    """Asynchronous server-side Session Manager with coordinated Refresh Token Rotation."""

    def __init__(
        self,
        config: AuthConfig,
        store: AsyncSessionStore,
        validator: AsyncAccessValidator,
        oauth: AsyncOAuthClient,
        *,
        profile: AsyncProfileService | None = None,
    ) -> None:
        self.config = config
        self._store = store
        self._validator = validator
        self._oauth = oauth
        self._profile = profile

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    async def create_session(
        self,
        tokens: OAuthTokens,
        user: UserContext | None = None,
    ) -> LocalSession:
        resolved_user = user
        if resolved_user is None or resolved_user.session_expires_at is None:
            decision = await self._validator.require(tokens.access_token)
            assert decision.user is not None
            resolved_user = (
                decision.user.with_profile(resolved_user)
                if resolved_user is not None
                else decision.user
            )
        if self._profile is not None and resolved_user.picture is None:
            try:
                profile_user = await self._profile.get_profile(tokens.access_token)
                if resolved_user.issuer is None or profile_user.issuer == resolved_user.issuer:
                    resolved_user = resolved_user.with_profile(profile_user)
            except (AuthError, httpx.HTTPError, OSError) as exc:
                _log.warning("session.profile_fetch_failed error=%s", type(exc).__name__)
        session = _build_session(self.config, tokens, resolved_user)
        await self._store.create(session)
        _log.info(
            "session.created expires_at=%s",
            session.expires_at.isoformat(),
        )
        return session

    async def update_user(self, session_id: str, user: UserContext) -> LocalSession | None:
        """Persist fresh profile attributes (e.g. picture) into an existing session."""
        session = await self._store.get(session_id)
        if session is None or session.is_expired():
            return None
        merged = (
            session.user.with_profile(user)
            if session.user.issuer is None or user.issuer == session.user.issuer
            else user
        )
        expires = _recompute_expiry(self.config, session, merged, utcnow())
        updated = LocalSession(
            id=session.id,
            csrf_token=session.csrf_token,
            user=merged,
            tokens=session.tokens,
            created_at=session.created_at,
            expires_at=expires,
            version=session.version + 1,
            token_generation=session.token_generation,
        )
        try:
            await self._store.replace(updated, expected_version=session.version)
        except (SessionNotFoundError, SessionRotationConflictError):
            return await self._store.get(session_id)
        return updated

    async def get_session(self, session_id: str) -> LocalSession:
        session = await self._store.get(session_id)
        if session is None:
            _log.info("session.not_found")
            raise SessionNotFoundError("Session not found")
        if session.is_expired():
            await self._store.delete(session_id)
            _log.info("session.deleted reason=expired")
            raise SessionExpiredError("Session expired")
        return session

    def cookies(self, session: LocalSession) -> tuple[CookieSpec, CookieSpec]:
        return _build_cookies(self.config, session)

    async def _plan_recovery(self) -> str | None:
        if not store_supports_refresh_recovery(self._store) or not can_sign_recovery_proof(
            self.config
        ):
            return None
        fn = getattr(self._oauth, "supports_refresh_recovery", None)
        if not callable(fn):
            return None
        res = fn()
        if asyncio.iscoroutine(res):
            res = await res
        if not res:
            return None
        return new_operation_id()

    async def _execute_refresh(
        self, current: LocalSession, *, owner: str, operation_id: str | None
    ) -> OAuthTokens:
        assert current.tokens.refresh_token is not None
        if operation_id is None:
            try:
                return await self._oauth.refresh_tokens(current.tokens.refresh_token)
            except ClientConfigurationError:
                _log.error(
                    "session.refresh_failed reason=invalid_client subject=%s", current.user.subject
                )
                await self._store.abandon_rotation(current.id, owner=owner)
                raise
            except OAuthFlowError:
                _log.warning(
                    "session.deleted reason=oauth_flow_error subject=%s", current.user.subject
                )
                await self._store.abandon_rotation(current.id, owner=owner)
                await self._store.delete(current.id)
                raise SessionExpiredError("Refresh token rejected or revoked") from None
            except (AuthUnavailableError, RateLimitError):
                _log.warning(
                    "session.refresh_failed reason=unavailable subject=%s", current.user.subject
                )
                await self._store.abandon_rotation(current.id, owner=owner)
                raise

        max_attempts = max(1, int(self.config.refresh_recovery_max_attempts))
        for attempt in range(max_attempts):
            proof_jwt, _ = build_recovery_proof(
                self.config,
                operation_id=operation_id,
                refresh_token=current.tokens.refresh_token,
            )
            try:
                return await self._oauth.refresh_tokens(
                    current.tokens.refresh_token,
                    idempotency_key=operation_id,
                    recovery_proof=proof_jwt,
                )
            except ClientConfigurationError:
                _log.error(
                    "session.refresh_failed reason=invalid_client subject=%s", current.user.subject
                )
                await self._store.abandon_rotation(current.id, owner=owner)
                raise
            except OAuthFlowError:
                _log.warning(
                    "session.deleted reason=oauth_flow_error subject=%s", current.user.subject
                )
                await self._store.abandon_rotation(current.id, owner=owner)
                await self._store.delete(current.id)
                raise SessionExpiredError("Refresh token rejected or revoked") from None
            except (AuthUnavailableError, RateLimitError) as exc:
                if attempt + 1 >= max_attempts:
                    _log.warning(
                        "session.refresh_failed reason=recovery_exhausted subject=%s",
                        current.user.subject,
                    )
                    raise
                await asyncio.sleep(retry_delay_seconds(self.config, attempt, exc))
        raise AuthUnavailableError("Refresh recovery exhausted retries")

    async def _coordinate_refresh(self, session: LocalSession) -> LocalSession:
        if not session.tokens.refresh_token:
            raise SessionExpiredError("Access token expired and no refresh token is available")
        old_digest = refresh_token_digest(session.tokens.refresh_token)
        owner = _new_id()
        planned_op_id = await self._plan_recovery()
        deadline = time.monotonic() + self.config.refresh_lock_wait_seconds

        while True:
            claim = await self._store.begin_rotation(
                session.id,
                owner=owner,
                old_refresh_digest=old_digest,
                lease_ttl_seconds=self.config.refresh_lock_ttl_seconds,
                operation_id=planned_op_id,
                source_generation=session.token_generation,
                protocol_version=REFRESH_RECOVERY_PROTOCOL_VERSION,
            )
            if claim.status == "missing":
                raise SessionNotFoundError("Session missing during refresh")
            if claim.status == "completed" and claim.session is not None:
                return claim.session
            if claim.status == "stale" and claim.session is not None:
                return claim.session
            if claim.status == "acquired":
                current = claim.session or session
                effective_op_id = (
                    claim.record.operation_id if claim.record is not None else planned_op_id
                )
                new_tokens = await self._execute_refresh(
                    current, owner=owner, operation_id=effective_op_id
                )
                updated = _with_tokens(self.config, current, new_tokens)
                ok = await self._store.complete_rotation(
                    current.id,
                    owner=owner,
                    old_refresh_digest=old_digest,
                    updated=updated,
                )
                _invalidate_validator(
                    self._validator,
                    token=current.tokens.access_token,
                    session_id=current.id,
                    issuer=self.config.issuer,
                )
                if not ok:
                    latest = await self._store.get(current.id)
                    if latest is not None and latest.version > current.version:
                        return latest
                    raise SessionRotationConflictError("Failed to commit token rotation")
                return updated
            if time.monotonic() >= deadline:
                raise SessionRotationConflictError("Timed out waiting for concurrent token refresh")
            await asyncio.sleep(self.config.refresh_lock_poll_seconds)

    async def authenticate(
        self,
        session_id: str,
        *,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
        required_roles: tuple[str, ...] = (),
        csrf_token: str | None = None,
        verify_csrf: bool = False,
    ) -> tuple[LocalSession, AccessDecision]:
        session = await self.get_session(session_id)
        if verify_csrf:
            _verify_csrf(session, csrf_token)

        refreshed = False
        if _access_needs_refresh(session) and session.tokens.refresh_token:
            session = await self._coordinate_refresh(session)
            refreshed = True
            if _access_needs_refresh(session) and session.tokens.refresh_token:
                session = await self._coordinate_refresh(session)

        try:
            decision = await self._validator.require(
                session.tokens.access_token,
                required_scopes=required_scopes,
                required_permissions=required_permissions,
                required_roles=required_roles,
                session_id=session.id,
            )
        except AuthenticationError:
            _invalidate_validator(
                self._validator,
                token=session.tokens.access_token,
                session_id=session.id,
                issuer=self.config.issuer,
            )
            if refreshed or not session.tokens.refresh_token:
                await self._store.delete(session.id)
                raise
            session = await self._coordinate_refresh(session)
            try:
                decision = await self._validator.require(
                    session.tokens.access_token,
                    required_scopes=required_scopes,
                    required_permissions=required_permissions,
                    required_roles=required_roles,
                    session_id=session.id,
                )
            except AuthenticationError:
                _invalidate_validator(
                    self._validator,
                    token=session.tokens.access_token,
                    session_id=session.id,
                    issuer=self.config.issuer,
                )
                _log.warning("session.deleted reason=post_refresh_401")
                await self._store.delete(session.id)
                raise

        assert decision.user is not None
        updated = _with_user(self.config, session, decision.user)
        if updated.is_expired():
            await self._store.delete(session.id)
            _log.info("session.deleted reason=central_expired")
            raise SessionExpiredError("Session expired")
        await self._store.replace(updated, expected_version=session.version)
        if refreshed:
            _log.info(
                "session.refreshed subject=%s token_generation=%s",
                updated.user.subject,
                updated.token_generation,
            )
        return updated, decision

    async def logout_local(self, session_id: str) -> None:
        session = await self._store.get(session_id)
        if session is not None:
            _invalidate_validator(
                self._validator,
                token=session.tokens.access_token,
                subject=session.user.subject,
                session_id=session.id,
                issuer=session.user.issuer or self.config.issuer,
            )
            await self._store.delete(session_id)
            _log.info("session.deleted reason=logout_local")
            if session.tokens.refresh_token:
                await self._oauth.revoke_token(
                    session.tokens.refresh_token, token_type_hint="refresh_token"
                )

    async def logout_global(
        self,
        session_id: str,
        *,
        post_logout_redirect_uri: str | None = None,
        state: str | None = None,
    ) -> str:
        session = await self._store.get(session_id)
        id_token_hint = session.tokens.id_token if session is not None else None
        if session is not None:
            _invalidate_validator(
                self._validator,
                token=session.tokens.access_token,
                subject=session.user.subject,
                session_id=session.id,
                issuer=session.user.issuer or self.config.issuer,
            )
            await self._store.delete(session_id)
            _log.info("session.deleted reason=logout_global")
        return await self._oauth.build_logout_url(
            id_token_hint=id_token_hint,
            post_logout_redirect_uri=post_logout_redirect_uri,
            state=state,
        )

    async def revoke_matching(self, subject: str | None, sid: str | None) -> int:
        _invalidate_validator(
            self._validator,
            subject=subject,
            session_id=sid,
            issuer=self.config.issuer,
        )
        count = await self._store.revoke_matching(subject, sid)
        _log.info("session.deleted reason=revoke_matching count=%s", count)
        return count
