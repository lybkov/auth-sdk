"""Session, OAuth authorization request, cookie, and back-channel logout models."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from .common import parse_datetime, utcnow
from .tokens import IdTokenClaims, OAuthTokens
from .user import UserContext


@dataclass(frozen=True, slots=True)
class AuthorizationRequest:
    state: str
    nonce: str
    code_verifier: str = field(repr=False)
    code_challenge: str
    redirect_uri: str
    scopes: tuple[str, ...]
    created_at: datetime
    expires_at: datetime
    return_to: str | None = None

    def is_expired(self, now: datetime | None = None) -> bool:
        return (now or utcnow()) >= self.expires_at

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "state": self.state,
            "nonce": self.nonce,
            "code_verifier": self.code_verifier,
            "code_challenge": self.code_challenge,
            "redirect_uri": self.redirect_uri,
            "scopes": list(self.scopes),
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
        }
        if self.return_to is not None:
            payload["return_to"] = self.return_to
        return payload

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> AuthorizationRequest:
        created_at = parse_datetime(payload.get("created_at"))
        expires_at = parse_datetime(payload.get("expires_at"))
        if created_at is None or expires_at is None:
            raise ValueError("invalid authorization request timestamps")
        raw_return_to = payload.get("return_to")
        return cls(
            state=str(payload["state"]),
            nonce=str(payload["nonce"]),
            code_verifier=str(payload["code_verifier"]),
            code_challenge=str(payload["code_challenge"]),
            redirect_uri=str(payload["redirect_uri"]),
            scopes=tuple(str(s) for s in (payload.get("scopes") or ())),
            created_at=created_at,
            expires_at=expires_at,
            return_to=str(raw_return_to) if isinstance(raw_return_to, str) else None,
        )


@dataclass(frozen=True, slots=True)
class AuthorizationResult:
    tokens: OAuthTokens
    id_token: IdTokenClaims | None
    user: UserContext
    return_to: str | None = None


@dataclass(frozen=True, slots=True)
class LocalSession:
    id: str = field(repr=False)
    csrf_token: str = field(repr=False)
    user: UserContext
    tokens: OAuthTokens
    created_at: datetime
    expires_at: datetime
    version: int = 1
    token_generation: int = 1

    def is_expired(self, now: datetime | None = None) -> bool:
        moment = now or utcnow()
        if moment >= self.expires_at:
            return True
        if self.user.session_expires_at is not None and moment >= self.user.session_expires_at:
            return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "csrf_token": self.csrf_token,
            "user": self.user.to_dict(),
            "tokens": self.tokens.to_dict(),
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "version": self.version,
            "token_generation": self.token_generation,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> LocalSession:
        created = parse_datetime(payload.get("created_at"))
        expires = parse_datetime(payload.get("expires_at"))
        if created is None or expires is None:
            raise ValueError("invalid session timestamps")
        return cls(
            id=str(payload["id"]),
            csrf_token=str(payload["csrf_token"]),
            user=UserContext.from_dict(payload["user"]),
            tokens=OAuthTokens.from_dict(payload["tokens"]),
            created_at=created,
            expires_at=expires,
            version=int(payload.get("version", 1)),
            token_generation=int(payload.get("token_generation", 1)),
        )


@dataclass(frozen=True, slots=True)
class CookieSpec:
    name: str
    value: str = field(repr=False)
    max_age: int
    secure: bool
    httponly: bool
    samesite: Literal["lax", "strict", "none"]
    path: str
    domain: str | None = None


@dataclass(frozen=True, slots=True)
class LogoutEvent:
    issuer: str
    audiences: tuple[str, ...]
    subject: str | None
    session_id: str | None
    jti: str
    issued_at: datetime
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True, slots=True)
class BackChannelResult:
    status: Literal["revoked", "duplicate"]
    revoked_sessions: int
    event: LogoutEvent
