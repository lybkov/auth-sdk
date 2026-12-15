"""OIDC Back-Channel Logout verification and idempotent session revocation."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any, Protocol

from ..config import AuthConfig
from ..discovery import AsyncDiscoveryService, DiscoveryService
from ..exceptions import BackChannelLogoutError, BackChannelUnavailableError, TokenValidationError
from ..models.common import parse_timestamp, utcnow
from ..models.session import BackChannelResult, LogoutEvent
from ..storage.interfaces import AsyncBackChannelOperationStore, BackChannelOperationStore

BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout"


class SessionRevoker(Protocol):
    def revoke_matching(self, subject: str | None, sid: str | None) -> int: ...


class AsyncSessionRevoker(Protocol):
    async def revoke_matching(self, subject: str | None, sid: str | None) -> int: ...


def _audiences(value: Any) -> tuple[str, ...]:
    if isinstance(value, str) and value:
        return (value,)
    if isinstance(value, list) and value and all(isinstance(item, str) for item in value):
        return tuple(value)
    raise BackChannelLogoutError("Logout token audience is invalid")


def validate_logout_token(
    claims: Mapping[str, Any], header: Mapping[str, Any], config: AuthConfig
) -> LogoutEvent:
    if header.get("typ") != "logout+jwt":
        raise BackChannelLogoutError("Logout token typ must be logout+jwt")
    if claims.get("iss") != config.issuer:
        raise BackChannelLogoutError("Logout token issuer mismatch")
    audiences = _audiences(claims.get("aud"))
    if config.effective_client_id not in audiences:
        raise BackChannelLogoutError("Logout token audience mismatch")
    if "nonce" in claims:
        raise BackChannelLogoutError("Logout token must not contain nonce")
    events = claims.get("events")
    if not isinstance(events, dict) or not isinstance(events.get(BACKCHANNEL_EVENT), dict):
        raise BackChannelLogoutError("Logout token lacks backchannel event")
    issued = claims.get("iat")
    if not isinstance(issued, int) or isinstance(issued, bool):
        raise BackChannelLogoutError("Logout token iat is invalid")
    now = utcnow()
    if issued > int(now.timestamp()) + config.clock_skew_seconds:
        raise BackChannelLogoutError("Logout token issued in the future")
    if int(now.timestamp()) - issued > config.logout_token_max_age_seconds:
        raise BackChannelLogoutError("Logout token is too old")
    expires = claims.get("exp")
    if expires is not None:
        if not isinstance(expires, int) or isinstance(expires, bool):
            raise BackChannelLogoutError("Logout token exp is invalid")
        if expires <= int(now.timestamp()) - config.clock_skew_seconds:
            raise BackChannelLogoutError("Logout token expired")
    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti or len(jti) > 512:
        raise BackChannelLogoutError("Logout token jti is invalid")
    subject = claims.get("sub")
    sid = claims.get("sid")
    if subject is not None and not isinstance(subject, str):
        raise BackChannelLogoutError("Logout token sub is invalid")
    if sid is not None and not isinstance(sid, str):
        raise BackChannelLogoutError("Logout token sid is invalid")
    if not subject and not sid:
        raise BackChannelLogoutError("Logout token requires sub or sid")
    return LogoutEvent(
        issuer=str(claims["iss"]),
        audiences=audiences,
        subject=subject or None,
        session_id=sid or None,
        jti=jti,
        issued_at=parse_timestamp(issued) or now,
        raw=dict(claims),
    )


def _op_expiry(config: AuthConfig) -> datetime:
    return utcnow() + timedelta(seconds=config.backchannel_max_replay_seconds)


class BackChannelLogoutService:
    def __init__(
        self,
        config: AuthConfig,
        discovery: DiscoveryService,
        store: BackChannelOperationStore,
    ) -> None:
        self.config = config
        self._discovery = discovery
        self._store = store

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    def process(self, logout_token: str, revoker: SessionRevoker) -> BackChannelResult:
        try:
            header, claims = self._discovery.verify_jwt(logout_token)
        except TokenValidationError as exc:
            raise BackChannelLogoutError(str(exc), code=exc.code) from None
        event = validate_logout_token(claims, header, self.config)
        state = self._store.begin(event.jti, _op_expiry(self.config))
        if state == "completed":
            return BackChannelResult(status="duplicate", revoked_sessions=0, event=event)
        if state == "in_progress":
            raise BackChannelUnavailableError("Logout token is already being processed")
        try:
            revoked = revoker.revoke_matching(event.subject, event.session_id)
            self._store.complete(event.jti)
        except Exception as exc:
            self._store.abandon(event.jti)
            raise BackChannelUnavailableError("Back-channel session revocation failed") from exc
        return BackChannelResult(status="revoked", revoked_sessions=revoked, event=event)


class AsyncBackChannelLogoutService:
    def __init__(
        self,
        config: AuthConfig,
        discovery: AsyncDiscoveryService,
        store: AsyncBackChannelOperationStore,
    ) -> None:
        self.config = config
        self._discovery = discovery
        self._store = store

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    async def process(self, logout_token: str, revoker: AsyncSessionRevoker) -> BackChannelResult:
        try:
            header, claims = await self._discovery.verify_jwt(logout_token)
        except TokenValidationError as exc:
            raise BackChannelLogoutError(str(exc), code=exc.code) from None
        event = validate_logout_token(claims, header, self.config)
        state = await self._store.begin(event.jti, _op_expiry(self.config))
        if state == "completed":
            return BackChannelResult(status="duplicate", revoked_sessions=0, event=event)
        if state == "in_progress":
            raise BackChannelUnavailableError("Logout token is already being processed")
        try:
            revoked = await revoker.revoke_matching(event.subject, event.session_id)
            await self._store.complete(event.jti)
        except Exception as exc:
            await self._store.abandon(event.jti)
            raise BackChannelUnavailableError("Back-channel session revocation failed") from exc
        return BackChannelResult(status="revoked", revoked_sessions=revoked, event=event)
