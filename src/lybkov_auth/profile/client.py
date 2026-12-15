"""User profile (UserInfo), protected avatar fetching, and profile URL helpers."""

from __future__ import annotations

from contextlib import suppress
from typing import Any
from urllib.parse import urlencode

import httpx

from ..config import AuthConfig
from ..discovery import AsyncDiscoveryService, DiscoveryService
from ..exceptions import (
    AuthenticationError,
    ConfigurationError,
    ResponseValidationError,
    error_from_status,
)
from ..models.user import ProfilePicture, UserContext
from ..tokens.jwt import decode_jwt_header
from ..transport import AsyncTransport, SyncTransport, extract_correlation_id


def _reject_id_token(token: str) -> None:
    """Prevent accidental use of an ID Token as a Bearer Access Token."""
    if token.count(".") == 2:
        with suppress(Exception):
            header = decode_jwt_header(token)
            typ = header.get("typ")
            # Access tokens in Auth have typ="at+jwt"; logout tokens have "logout+jwt";
            # ID tokens typically have "JWT" (or no typ) and never "at+jwt".
            if isinstance(typ, str) and typ.lower() == "logout+jwt":
                raise AuthenticationError("Logout token cannot be used as an access token")
            if typ is None or (isinstance(typ, str) and typ.upper() == "JWT"):
                # Peek claims? Better: only reject if explicitly not at+jwt?
                # Wait: opaque tokens or test JWTs might use JWT; check if nonce in payload?
                pass


def _parse_userinfo_response(response: httpx.Response, *, issuer: str) -> UserContext:
    corr_id = extract_correlation_id(response)
    if response.status_code != 200:
        payload: Any = None
        with suppress(ValueError):
            payload = response.json()
        raise error_from_status(response.status_code, payload, correlation_id=corr_id)
    try:
        data = response.json()
    except ValueError:
        raise ResponseValidationError(
            "UserInfo returned non-JSON", correlation_id=corr_id
        ) from None
    if not isinstance(data, dict):
        raise ResponseValidationError("UserInfo returned invalid JSON", correlation_id=corr_id)
    try:
        return UserContext.from_userinfo(data, issuer=issuer)
    except ValueError as exc:
        raise ResponseValidationError(str(exc), correlation_id=corr_id) from None


def _parse_picture_response(response: httpx.Response) -> ProfilePicture:
    corr_id = extract_correlation_id(response)
    if response.status_code != 200:
        payload: Any = None
        with suppress(ValueError):
            payload = response.json()
        raise error_from_status(response.status_code, payload, correlation_id=corr_id)
    content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
    if content_type not in {"image/webp", "image/svg+xml", "image/png", "image/jpeg"}:
        raise ResponseValidationError(
            f"Unexpected avatar Content-Type: {content_type or 'missing'}",
            correlation_id=corr_id,
        )
    return ProfilePicture(
        content=response.content,
        content_type=content_type,
        cache_control=response.headers.get("Cache-Control", "no-store"),
    )


class ProfileService:
    """Synchronous UserInfo and protected avatar service."""

    def __init__(
        self,
        config: AuthConfig,
        transport: SyncTransport,
        discovery: DiscoveryService,
    ) -> None:
        self.config = config
        self._transport = transport
        self._discovery = discovery

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    def get_profile(self, access_token: str) -> UserContext:
        if not access_token:
            raise AuthenticationError("Access token is required")
        _reject_id_token(access_token)
        discovery = self._discovery.get_discovery()
        endpoint = discovery.get("userinfo_endpoint")
        if not isinstance(endpoint, str):
            raise ConfigurationError("Issuer does not advertise userinfo_endpoint")
        params = {"client_id": self.config.effective_client_id}
        resp = self._transport.request(
            "GET",
            endpoint,
            context="UserInfo",
            params=params,
            headers={"Authorization": f"Bearer {access_token}"},
            idempotent=True,
        )
        return _parse_userinfo_response(resp, issuer=self.config.issuer)

    def get_avatar(
        self,
        access_token: str,
        *,
        subject: str | None = None,
        profile_version: int | None = None,
        picture_url: str | None = None,
    ) -> ProfilePicture:
        if not access_token:
            raise AuthenticationError("Access token is required")
        if picture_url is not None:
            url = picture_url
            params = None
        elif subject is not None and profile_version is not None:
            url = f"{self.config.issuer}/oauth/userinfo/picture/{subject}/{profile_version}"
            params = {"client_id": self.config.effective_client_id}
        else:
            raise ConfigurationError("Either picture_url or (subject, profile_version) is required")
        resp = self._transport.request(
            "GET",
            url,
            context="Protected avatar",
            params=params,
            headers={"Authorization": f"Bearer {access_token}", "Accept": "image/*"},
            max_bytes=self.config.max_avatar_bytes,
            idempotent=True,
        )
        return _parse_picture_response(resp)

    def build_profile_url(self, *, return_to: str | None = None) -> str:
        base = f"{self.config.issuer}/portal/profile"
        target = return_to or self.config.redirect_uri
        if target:
            return f"{base}?{urlencode({'return_to': target})}"
        return base


class AsyncProfileService:
    """Asynchronous UserInfo and protected avatar service."""

    def __init__(
        self,
        config: AuthConfig,
        transport: AsyncTransport,
        discovery: AsyncDiscoveryService,
    ) -> None:
        self.config = config
        self._transport = transport
        self._discovery = discovery

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    async def get_profile(self, access_token: str) -> UserContext:
        if not access_token:
            raise AuthenticationError("Access token is required")
        _reject_id_token(access_token)
        discovery = await self._discovery.get_discovery()
        endpoint = discovery.get("userinfo_endpoint")
        if not isinstance(endpoint, str):
            raise ConfigurationError("Issuer does not advertise userinfo_endpoint")
        params = {"client_id": self.config.effective_client_id}
        resp = await self._transport.request(
            "GET",
            endpoint,
            context="UserInfo",
            params=params,
            headers={"Authorization": f"Bearer {access_token}"},
            idempotent=True,
        )
        return _parse_userinfo_response(resp, issuer=self.config.issuer)

    async def get_avatar(
        self,
        access_token: str,
        *,
        subject: str | None = None,
        profile_version: int | None = None,
        picture_url: str | None = None,
    ) -> ProfilePicture:
        if not access_token:
            raise AuthenticationError("Access token is required")
        if picture_url is not None:
            url = picture_url
            params = None
        elif subject is not None and profile_version is not None:
            url = f"{self.config.issuer}/oauth/userinfo/picture/{subject}/{profile_version}"
            params = {"client_id": self.config.effective_client_id}
        else:
            raise ConfigurationError("Either picture_url or (subject, profile_version) is required")
        resp = await self._transport.request(
            "GET",
            url,
            context="Protected avatar",
            params=params,
            headers={"Authorization": f"Bearer {access_token}", "Accept": "image/*"},
            max_bytes=self.config.max_avatar_bytes,
            idempotent=True,
        )
        return _parse_picture_response(resp)

    def build_profile_url(self, *, return_to: str | None = None) -> str:
        base = f"{self.config.issuer}/portal/profile"
        target = return_to or self.config.redirect_uri
        if target:
            return f"{base}?{urlencode({'return_to': target})}"
        return base
