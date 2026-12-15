"""OAuth2 / OIDC token models."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .common import parse_datetime, utcnow


@dataclass(frozen=True, slots=True)
class OAuthTokens:
    access_token: str = field(repr=False)
    token_type: str
    expires_in: int
    refresh_token: str | None = field(default=None, repr=False)
    scopes: tuple[str, ...] = ()
    id_token: str | None = field(default=None, repr=False)
    obtained_at: datetime = field(default_factory=utcnow)

    @property
    def expires_at(self) -> datetime:
        return self.obtained_at + timedelta(seconds=self.expires_in)

    @classmethod
    def from_response(cls, payload: Mapping[str, Any]) -> OAuthTokens:
        access = payload.get("access_token")
        token_type = payload.get("token_type")
        expires_in = payload.get("expires_in")
        refresh = payload.get("refresh_token")
        id_token = payload.get("id_token")
        scope = payload.get("scope")
        if not isinstance(access, str) or not access:
            raise ValueError("missing access_token")
        if not isinstance(token_type, str) or token_type.lower() != "bearer":
            raise ValueError("unsupported token_type")
        if not isinstance(expires_in, int) or isinstance(expires_in, bool) or expires_in <= 0:
            raise ValueError("invalid expires_in")
        if refresh is not None and not isinstance(refresh, str):
            raise ValueError("invalid refresh_token")
        if id_token is not None and not isinstance(id_token, str):
            raise ValueError("invalid id_token")
        scopes = tuple(scope.split()) if isinstance(scope, str) else ()
        return cls(
            access_token=access,
            token_type=token_type,
            expires_in=expires_in,
            refresh_token=refresh or None,
            scopes=scopes,
            id_token=id_token,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "access_token": self.access_token,
            "token_type": self.token_type,
            "expires_in": self.expires_in,
            "refresh_token": self.refresh_token,
            "scopes": list(self.scopes),
            "id_token": self.id_token,
            "obtained_at": self.obtained_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> OAuthTokens:
        obtained = parse_datetime(payload.get("obtained_at")) or utcnow()
        scopes = payload.get("scopes")
        return cls(
            access_token=str(payload["access_token"]),
            token_type=str(payload["token_type"]),
            expires_in=int(payload["expires_in"]),
            refresh_token=payload.get("refresh_token"),
            scopes=tuple(scopes) if isinstance(scopes, list) else (),
            id_token=payload.get("id_token"),
            obtained_at=obtained,
        )


@dataclass(frozen=True, slots=True)
class IdTokenClaims:
    issuer: str
    subject: str
    audiences: tuple[str, ...]
    expires_at: datetime
    issued_at: datetime
    nonce: str | None = None
    authorized_party: str | None = None
    session_id: str | None = None
    auth_time: datetime | None = None
    amr: tuple[str, ...] = ()
    acr: str | None = None
    name: str | None = None
    preferred_username: str | None = None
    email: str | None = None
    email_verified: bool | None = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True, slots=True)
class IntrospectionResult:
    active: bool
    subject: str | None = None
    client_id: str | None = None
    audiences: tuple[str, ...] = ()
    issuer: str | None = None
    scopes: tuple[str, ...] = ()
    session_id: str | None = None
    expires_at: datetime | None = None
    token_type: str | None = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)
