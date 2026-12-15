"""User profile, access decision, and protected avatar models."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .common import parse_datetime, parse_timestamp, str_or_none, uuid_text


@dataclass(frozen=True, slots=True)
class UserContext:
    """Typed user identity and authorization context.

    Users are uniquely identified solely by ``(issuer, subject)``.
    """

    subject: str
    issuer: str | None = None
    application_id: str | None = None
    client_id: str | None = None
    scopes: tuple[str, ...] = ()
    permissions: tuple[str, ...] = ()
    roles: tuple[str, ...] = ()
    role: str | None = None
    session_id: str | None = None
    auth_time: datetime | None = None
    amr: tuple[str, ...] = ()
    acr: str | None = None
    token_type: str | None = None
    expires_at: datetime | None = None
    session_expires_at: datetime | None = None
    name: str | None = None
    preferred_username: str | None = None
    email: str | None = None
    email_verified: bool | None = None
    picture: str | None = None
    profile_version: int | None = None
    updated_at: datetime | None = None
    profile_url: str | None = None
    claims: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @property
    def identity_key(self) -> tuple[str | None, str]:
        """Canonical unique identifier pair ``(issuer, subject)``."""
        return (self.issuer, self.subject)

    @property
    def username(self) -> str:
        value = (
            self.preferred_username
            or self.claims.get("preferred_username")
            or self.claims.get("username")
        )
        return str(value) if value else self.subject

    @property
    def display_name(self) -> str:
        value = self.name or self.claims.get("name") or self.claims.get("display_name")
        return str(value) if value else self.username

    def has_role(self, role_name: str) -> bool:
        return role_name == self.role or role_name in self.roles

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions

    def has_all_permissions(self, *permissions: str) -> bool:
        return all(perm in self.permissions for perm in permissions)

    def has_any_permission(self, *permissions: str) -> bool:
        return any(perm in self.permissions for perm in permissions)

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes

    def with_profile(self, profile: UserContext) -> UserContext:
        """Merge profile fields while preserving online-validated authz fields."""
        return UserContext(
            subject=self.subject,
            issuer=self.issuer or profile.issuer,
            application_id=self.application_id or profile.application_id,
            client_id=self.client_id or profile.client_id,
            scopes=self.scopes or profile.scopes,
            permissions=self.permissions or profile.permissions,
            roles=self.roles or profile.roles,
            role=self.role or profile.role,
            session_id=self.session_id or profile.session_id,
            auth_time=self.auth_time or profile.auth_time,
            amr=self.amr or profile.amr,
            acr=self.acr or profile.acr,
            token_type=self.token_type or profile.token_type,
            expires_at=self.expires_at or profile.expires_at,
            session_expires_at=self.session_expires_at or profile.session_expires_at,
            name=profile.name if profile.name is not None else self.name,
            preferred_username=(
                profile.preferred_username
                if profile.preferred_username is not None
                else self.preferred_username
            ),
            email=profile.email if profile.email is not None else self.email,
            email_verified=(
                profile.email_verified
                if profile.email_verified is not None
                else self.email_verified
            ),
            picture=profile.picture if profile.picture is not None else self.picture,
            profile_version=(
                profile.profile_version
                if profile.profile_version is not None
                else self.profile_version
            ),
            updated_at=profile.updated_at if profile.updated_at is not None else self.updated_at,
            profile_url=profile.profile_url
            if profile.profile_url is not None
            else self.profile_url,
            claims={**dict(self.claims), **dict(profile.claims)},
        )

    @classmethod
    def from_userinfo(
        cls,
        payload: Mapping[str, Any],
        *,
        issuer: str | None = None,
    ) -> UserContext:
        sub = payload.get("sub")
        if not isinstance(sub, str) or not sub:
            raise ValueError("userinfo response missing sub")
        roles_raw = payload.get("roles")
        roles = tuple(str(r) for r in roles_raw) if isinstance(roles_raw, list) else ()
        role = str_or_none(payload.get("role")) or (roles[0] if roles else None)
        perms_raw = payload.get("permissions")
        permissions = tuple(str(p) for p in perms_raw) if isinstance(perms_raw, list) else ()
        pv_raw = payload.get("profile_version")
        profile_version = (
            pv_raw if isinstance(pv_raw, int) and not isinstance(pv_raw, bool) else None
        )
        updated_raw = payload.get("updated_at")
        updated_at = parse_timestamp(updated_raw) or parse_datetime(updated_raw)
        return cls(
            subject=sub,
            issuer=issuer or str_or_none(payload.get("iss")),
            roles=roles,
            role=role,
            permissions=permissions,
            name=str_or_none(payload.get("name")),
            preferred_username=str_or_none(payload.get("preferred_username")),
            email=str_or_none(payload.get("email")),
            email_verified=(
                payload.get("email_verified")
                if isinstance(payload.get("email_verified"), bool)
                else None
            ),
            picture=str_or_none(payload.get("picture")),
            profile_version=profile_version,
            updated_at=updated_at,
            profile_url=str_or_none(payload.get("profile_url")),
            claims=dict(payload),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "issuer": self.issuer,
            "application_id": self.application_id,
            "client_id": self.client_id,
            "scopes": list(self.scopes),
            "permissions": list(self.permissions),
            "roles": list(self.roles),
            "role": self.role,
            "session_id": self.session_id,
            "auth_time": self.auth_time.isoformat() if self.auth_time else None,
            "amr": list(self.amr),
            "acr": self.acr,
            "token_type": self.token_type,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "session_expires_at": (
                self.session_expires_at.isoformat() if self.session_expires_at else None
            ),
            "name": self.name,
            "preferred_username": self.preferred_username,
            "email": self.email,
            "email_verified": self.email_verified,
            "picture": self.picture,
            "profile_version": self.profile_version,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "profile_url": self.profile_url,
            "claims": dict(self.claims),
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> UserContext:
        roles = tuple(str(r) for r in (payload.get("roles") or ()))
        pv_raw = payload.get("profile_version")
        return cls(
            subject=str(payload["subject"]),
            issuer=str_or_none(payload.get("issuer")),
            application_id=str_or_none(payload.get("application_id")),
            client_id=str_or_none(payload.get("client_id")),
            scopes=tuple(str(s) for s in (payload.get("scopes") or ())),
            permissions=tuple(str(p) for p in (payload.get("permissions") or ())),
            roles=roles,
            role=str_or_none(payload.get("role")) or (roles[0] if roles else None),
            session_id=str_or_none(payload.get("session_id")),
            auth_time=parse_datetime(payload.get("auth_time")),
            amr=tuple(str(a) for a in (payload.get("amr") or ())),
            acr=str_or_none(payload.get("acr")),
            token_type=str_or_none(payload.get("token_type")),
            expires_at=parse_datetime(payload.get("expires_at")),
            session_expires_at=parse_datetime(payload.get("session_expires_at")),
            name=str_or_none(payload.get("name")),
            preferred_username=str_or_none(payload.get("preferred_username")),
            email=str_or_none(payload.get("email")),
            email_verified=(
                payload.get("email_verified")
                if isinstance(payload.get("email_verified"), bool)
                else None
            ),
            picture=str_or_none(payload.get("picture")),
            profile_version=(
                pv_raw if isinstance(pv_raw, int) and not isinstance(pv_raw, bool) else None
            ),
            updated_at=parse_datetime(payload.get("updated_at")),
            profile_url=str_or_none(payload.get("profile_url")),
            claims=dict(payload.get("claims") or {}),
        )


@dataclass(frozen=True, slots=True)
class AccessDecision:
    active: bool
    allowed: bool
    user: UserContext | None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_response(
        cls,
        payload: Mapping[str, Any],
        *,
        issuer: str | None = None,
    ) -> AccessDecision:
        active = payload.get("active")
        allowed = payload.get("allowed")
        if not isinstance(active, bool) or not isinstance(allowed, bool):
            raise ValueError("active/allowed must be booleans")
        sub = payload.get("sub")
        user = None
        if active:
            if not isinstance(sub, str) or not sub:
                raise ValueError("active response requires sub")
            raw_session_expires = payload.get("session_expires_at")
            session_expires = parse_datetime(raw_session_expires)
            if raw_session_expires is not None and session_expires is None:
                raise ValueError("invalid session_expires_at")
            roles = tuple(str(r) for r in (payload.get("roles") or ()))
            role = str_or_none(payload.get("role")) or (roles[0] if roles else None)
            user = UserContext(
                subject=sub,
                issuer=issuer or str_or_none(payload.get("iss")),
                application_id=uuid_text(payload.get("application_id")),
                client_id=str_or_none(payload.get("client_id")),
                scopes=tuple(str(s) for s in (payload.get("scopes") or ())),
                permissions=tuple(str(p) for p in (payload.get("permissions") or ())),
                roles=roles,
                role=role,
                session_id=uuid_text(payload.get("session_id")),
                auth_time=parse_datetime(payload.get("auth_time")),
                amr=tuple(str(a) for a in (payload.get("amr") or ())),
                acr=str_or_none(payload.get("acr")),
                token_type=str_or_none(payload.get("token_type")),
                expires_at=parse_datetime(payload.get("expires_at")),
                session_expires_at=session_expires,
                preferred_username=str_or_none(payload.get("preferred_username")),
                claims={"sub": sub, "preferred_username": payload.get("preferred_username")},
            )
        return cls(active=active, allowed=allowed, user=user, raw=dict(payload))


@dataclass(frozen=True, slots=True)
class ProfilePicture:
    content: bytes = field(repr=False)
    content_type: str
    cache_control: str = "no-store"
