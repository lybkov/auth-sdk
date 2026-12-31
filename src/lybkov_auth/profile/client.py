"""User profile (UserInfo), protected avatar fetching, and profile URL helpers."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from contextlib import suppress
from typing import Any
from urllib.parse import quote, urlencode

import httpx

from ..config import AuthConfig
from ..discovery import AsyncDiscoveryService, DiscoveryService
from ..exceptions import (
    AuthenticationError,
    ConfigurationError,
    ResponseValidationError,
    TokenValidationError,
    error_from_status,
)
from ..models.user import ProfilePicture, UserContext
from ..tokens.jwt import decode_jwt_header
from ..transport import AsyncTransport, SyncTransport, extract_correlation_id
from ..transport.ssrf import require_issuer_origin


def _reject_logout_token(token: str) -> None:
    """Reject tokens explicitly marked for Back-Channel Logout."""
    if token.count(".") != 2:
        return
    try:
        typ = decode_jwt_header(token).get("typ")
    except TokenValidationError:
        return
    if isinstance(typ, str) and typ.lower() == "logout+jwt":
        raise AuthenticationError("Logout token cannot be used as an access token")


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


_FORBIDDEN_SVG_TAGS = frozenset(
    {
        "script",
        "foreignobject",
        "iframe",
        "frame",
        "frameset",
        "object",
        "embed",
        "applet",
        "link",
        "meta",
        "base",
        "handler",
        "animate",
        "animatetransform",
        "animatemotion",
        "set",
    }
)
_URL_ATTRS = frozenset({"href", "src", "action", "formaction"})
_UNSAFE_CSS_RE = re.compile(r"(?:url\s*\(|expression\s*\(|@import|javascript\s*:)", re.IGNORECASE)


def _validate_safe_svg(content: bytes, *, corr_id: str | None = None) -> bytes:
    """Validate that an SVG avatar contains no scripts, active content, or external links."""
    if not content.strip():
        raise ResponseValidationError("Empty SVG avatar content", correlation_id=corr_id)
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ResponseValidationError("Invalid SVG encoding", correlation_id=corr_id) from exc
    lowered = text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise ResponseValidationError("Unsafe SVG declarations", correlation_id=corr_id)
    try:
        root = ET.fromstring(text)  # noqa: S314 - DOCTYPE/ENTITY rejected above
    except ET.ParseError as exc:
        raise ResponseValidationError(
            "Malformed SVG avatar content", correlation_id=corr_id
        ) from exc
    if root.tag.rsplit("}", 1)[-1].lower() != "svg":
        raise ResponseValidationError("Invalid SVG root element", correlation_id=corr_id)

    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1].lower() if isinstance(elem.tag, str) else ""
        if not tag or tag in _FORBIDDEN_SVG_TAGS:
            raise ResponseValidationError(
                f"Forbidden SVG element: {tag or 'unknown'}", correlation_id=corr_id
            )
        for attr_name, attr_val in elem.attrib.items():
            attr = attr_name.rsplit("}", 1)[-1].lower()
            val = attr_val.strip()
            val_compact = re.sub(r"[\s\x00-\x1f]+", "", val).lower()
            if attr.startswith("on"):
                raise ResponseValidationError("Forbidden SVG event handler", correlation_id=corr_id)
            if "javascript:" in val_compact or "vbscript:" in val_compact:
                raise ResponseValidationError("Forbidden SVG script URI", correlation_id=corr_id)
            if attr in _URL_ATTRS and val and not val.startswith("#"):
                raise ResponseValidationError(
                    "Forbidden external SVG reference", correlation_id=corr_id
                )
            if attr == "style" and _UNSAFE_CSS_RE.search(val):
                raise ResponseValidationError("Forbidden SVG style content", correlation_id=corr_id)
    return content


def _parse_picture_response(response: httpx.Response) -> ProfilePicture:
    corr_id = extract_correlation_id(response)
    if response.status_code != 200:
        payload: Any = None
        with suppress(ValueError):
            payload = response.json()
        raise error_from_status(response.status_code, payload, correlation_id=corr_id)
    content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
    if content_type not in {"image/webp", "image/png", "image/jpeg", "image/svg+xml"}:
        raise ResponseValidationError(
            "Unexpected avatar Content-Type",
            correlation_id=corr_id,
        )
    content = (
        _validate_safe_svg(response.content, corr_id=corr_id)
        if content_type == "image/svg+xml"
        else response.content
    )
    return ProfilePicture(
        content=content,
        content_type=content_type,
        cache_control="no-store",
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
        _reject_logout_token(access_token)
        discovery = self._discovery.get_discovery()
        endpoint = discovery.get("userinfo_endpoint")
        if not isinstance(endpoint, str):
            raise ConfigurationError("Issuer does not advertise userinfo_endpoint")
        require_issuer_origin(endpoint, self.config.issuer)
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
            url = (
                f"{self.config.issuer}/oauth/userinfo/picture/"
                f"{quote(subject, safe='')}/{profile_version}"
            )
            params = {"client_id": self.config.effective_client_id}
        else:
            raise ConfigurationError("Either picture_url or (subject, profile_version) is required")
        require_issuer_origin(url, self.config.issuer)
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
        _reject_logout_token(access_token)
        discovery = await self._discovery.get_discovery()
        endpoint = discovery.get("userinfo_endpoint")
        if not isinstance(endpoint, str):
            raise ConfigurationError("Issuer does not advertise userinfo_endpoint")
        require_issuer_origin(endpoint, self.config.issuer)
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
            url = (
                f"{self.config.issuer}/oauth/userinfo/picture/"
                f"{quote(subject, safe='')}/{profile_version}"
            )
            params = {"client_id": self.config.effective_client_id}
        else:
            raise ConfigurationError("Either picture_url or (subject, profile_version) is required")
        require_issuer_origin(url, self.config.issuer)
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
