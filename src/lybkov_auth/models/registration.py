"""Application registration, credentials state, and compatibility models."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlsplit

from joserfc import jwk

from ..config import SecretValue
from ..exceptions import ConfigurationError
from .common import parse_datetime

_APP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_PERM_CODE_RE = re.compile(r"^[a-z][a-z0-9_.:-]{1,127}$")
_SECRET_MARKERS = ("sk-", "ghp_", "pat_", "-----BEGIN ", "password=", "client_secret=")


def normalize_origin(raw_url: str) -> str:
    parsed = urlsplit(raw_url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme not in {"http", "https"} or not host:
        raise ConfigurationError("invalid URL origin")
    if parsed.username or parsed.password or parsed.fragment:
        raise ConfigurationError("URL must not contain userinfo or fragment")
    try:
        port = parsed.port
    except ValueError:
        raise ConfigurationError("invalid URL port") from None
    eff_port = port if port is not None else (443 if scheme == "https" else 80)
    return f"{scheme}://{host}:{eff_port}"


def _check_no_secrets_in_text(value: str, field_name: str) -> None:
    for marker in _SECRET_MARKERS:
        if marker in value:
            raise ConfigurationError(f"secrets are not allowed in manifest field {field_name}")


@dataclass(frozen=True, slots=True)
class ManifestPermission:
    code: str
    description: str = ""

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "description": self.description}


@dataclass(frozen=True, slots=True)
class AppManifest:
    app_id: str
    name: str
    description: str
    app_url: str
    redirect_uris: tuple[str, ...]
    client_type: Literal["confidential", "public"] = "confidential"
    scopes: tuple[str, ...] = ("openid", "profile")
    permissions: tuple[ManifestPermission, ...] = ()
    grant_types: tuple[str, ...] = ("authorization_code", "refresh_token")
    contract_version: str = "1.0"

    def validate(self) -> None:
        if self.contract_version != "1.0":
            raise ConfigurationError("unsupported registration contract_version (expected '1.0')")
        if not _APP_ID_RE.match(self.app_id):
            raise ConfigurationError("invalid app_id")
        if not self.name.strip() or len(self.name) > 128:
            raise ConfigurationError("invalid application name")
        _check_no_secrets_in_text(self.name, "name")
        if len(self.description) > 1024:
            raise ConfigurationError("invalid application description")
        _check_no_secrets_in_text(self.description, "description")
        app_origin = normalize_origin(self.app_url)
        if not self.redirect_uris or len(self.redirect_uris) > 32:
            raise ConfigurationError("redirect_uris must have 1..32 entries")
        if len(set(self.redirect_uris)) != len(self.redirect_uris):
            raise ConfigurationError("redirect_uris must be unique")
        for uri in self.redirect_uris:
            _check_no_secrets_in_text(uri, "redirect_uris")
            if normalize_origin(uri) != app_origin:
                raise ConfigurationError("redirect_uri origin must match app_url origin")
        if not self.scopes or len(self.scopes) > 16:
            raise ConfigurationError("scopes must have 1..16 entries")
        if len(set(self.scopes)) != len(self.scopes):
            raise ConfigurationError("duplicate_scope in manifest")
        if "openid" not in self.scopes:
            raise ConfigurationError("openid scope is required")
        seen_perms: set[str] = set()
        for perm in self.permissions:
            if not _PERM_CODE_RE.match(perm.code):
                raise ConfigurationError(f"invalid permission code: {perm.code}")
            if perm.code in seen_perms:
                raise ConfigurationError(f"duplicate_permission: {perm.code}")
            seen_perms.add(perm.code)
        if self.client_type not in {"confidential", "public"}:
            raise ConfigurationError("invalid client_type")
        if not self.grant_types or "authorization_code" not in self.grant_types:
            raise ConfigurationError("authorization_code grant_type is required")
        if "offline_access" in self.scopes and "refresh_token" not in self.grant_types:
            raise ConfigurationError("offline_access scope requires refresh_token grant_type")

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return {
            "contract_version": self.contract_version,
            "app_id": self.app_id,
            "name": self.name,
            "description": self.description,
            "app_url": self.app_url,
            "redirect_uris": list(self.redirect_uris),
            "client_type": self.client_type,
            "scopes": list(self.scopes),
            "permissions": [p.to_dict() for p in self.permissions],
            "grant_types": list(self.grant_types),
        }


@dataclass
class RegistrationState:
    app_id: str
    instance_private_jwk: dict[str, Any] = field(default_factory=dict, repr=False)
    pending_instance_private_jwk: dict[str, Any] = field(default_factory=dict, repr=False)
    previous_instance_private_jwk: dict[str, Any] = field(default_factory=dict, repr=False)
    pending_rotation_challenge_id: str | None = None
    pending_rotation_id: str | None = None
    version: int = 1
    request_id: str | None = None
    request_type: str | None = None
    status: str | None = None
    oauth_client_id: str | None = None
    challenge_id: str | None = None
    client_id: str | None = None
    client_secret: SecretValue | None = field(default=None, repr=False)
    credentials_oauth_client_id: str | None = None
    approved_scopes: tuple[str, ...] = ()
    approved_permissions: tuple[str, ...] = ()
    operation_id: str | None = None
    intent_id: str | None = None
    authorize_url: str | None = None
    request_hash: str | None = None
    expires_at: datetime | None = None
    verification_method: str | None = None
    return_to: str | None = None
    state_hash: str | None = None
    last_attempt_at: datetime | None = None
    last_error_code: str | None = None
    recovery_status: str | None = None
    auto_recovery_available: bool | None = None
    auto_recovery_reason: str | None = None

    def public_jwk(self) -> dict[str, Any]:
        if not self.instance_private_jwk:
            raise ConfigurationError("instance key is not initialized")
        key = jwk.OKPKey.import_key(self.instance_private_jwk)
        return dict(key.as_dict(private=False))

    def to_storage_dict(self) -> dict[str, Any]:
        return {
            "app_id": self.app_id,
            "instance_private_jwk": dict(self.instance_private_jwk),
            "pending_instance_private_jwk": dict(self.pending_instance_private_jwk),
            "previous_instance_private_jwk": dict(self.previous_instance_private_jwk),
            "pending_rotation_challenge_id": self.pending_rotation_challenge_id,
            "pending_rotation_id": self.pending_rotation_id,
            "version": self.version,
            "request_id": self.request_id,
            "request_type": self.request_type,
            "status": self.status,
            "oauth_client_id": self.oauth_client_id,
            "challenge_id": self.challenge_id,
            "client_id": self.client_id,
            "credentials_oauth_client_id": self.credentials_oauth_client_id,
            "client_secret": (
                self.client_secret.get_secret_value() if self.client_secret is not None else None
            ),
            "approved_scopes": list(self.approved_scopes),
            "approved_permissions": list(self.approved_permissions),
            "operation_id": self.operation_id,
            "intent_id": self.intent_id,
            "authorize_url": self.authorize_url,
            "request_hash": self.request_hash,
            "expires_at": self.expires_at.isoformat() if self.expires_at is not None else None,
            "verification_method": self.verification_method,
            "return_to": self.return_to,
            "state_hash": self.state_hash,
            "last_attempt_at": (
                self.last_attempt_at.isoformat() if self.last_attempt_at is not None else None
            ),
            "last_error_code": self.last_error_code,
            "recovery_status": self.recovery_status,
            "auto_recovery_available": self.auto_recovery_available,
            "auto_recovery_reason": self.auto_recovery_reason,
        }

    @classmethod
    def from_storage_dict(cls, data: Mapping[str, Any]) -> RegistrationState:
        app_id = data.get("app_id")
        if not isinstance(app_id, str) or not app_id.strip():
            raise ConfigurationError("invalid registration state file")
        raw_secret = data.get("client_secret")
        if raw_secret is not None and not isinstance(raw_secret, str):
            raise ConfigurationError("invalid registration state file")
        raw_version = data.get("version", 1)
        if not isinstance(raw_version, int) or isinstance(raw_version, bool) or raw_version < 1:
            raise ConfigurationError("invalid registration state file")
        secret = SecretValue(raw_secret) if isinstance(raw_secret, str) and raw_secret else None
        raw_jwk = data.get("instance_private_jwk")
        raw_pending_jwk = data.get("pending_instance_private_jwk")
        raw_prev_jwk = data.get("previous_instance_private_jwk")
        return cls(
            app_id=app_id,
            instance_private_jwk=dict(raw_jwk) if isinstance(raw_jwk, Mapping) else {},
            pending_instance_private_jwk=(
                dict(raw_pending_jwk) if isinstance(raw_pending_jwk, Mapping) else {}
            ),
            previous_instance_private_jwk=(
                dict(raw_prev_jwk) if isinstance(raw_prev_jwk, Mapping) else {}
            ),
            pending_rotation_challenge_id=(
                str(data["pending_rotation_challenge_id"])
                if data.get("pending_rotation_challenge_id")
                else None
            ),
            pending_rotation_id=(
                str(data["pending_rotation_id"]) if data.get("pending_rotation_id") else None
            ),
            version=raw_version,
            request_id=str(data["request_id"]) if data.get("request_id") else None,
            request_type=str(data["request_type"]) if data.get("request_type") else None,
            status=str(data["status"]) if data.get("status") else None,
            oauth_client_id=str(data["oauth_client_id"]) if data.get("oauth_client_id") else None,
            challenge_id=str(data["challenge_id"]) if data.get("challenge_id") else None,
            client_id=str(data["client_id"]) if data.get("client_id") else None,
            credentials_oauth_client_id=(
                str(data.get("credentials_oauth_client_id") or data.get("oauth_client_id"))
                if data.get("client_id")
                and (data.get("credentials_oauth_client_id") or data.get("oauth_client_id"))
                else None
            ),
            client_secret=secret,
            approved_scopes=tuple(str(s) for s in (data.get("approved_scopes") or ())),
            approved_permissions=tuple(str(p) for p in (data.get("approved_permissions") or ())),
            operation_id=str(data["operation_id"]) if data.get("operation_id") else None,
            intent_id=str(data["intent_id"]) if data.get("intent_id") else None,
            authorize_url=str(data["authorize_url"]) if data.get("authorize_url") else None,
            request_hash=str(data["request_hash"]) if data.get("request_hash") else None,
            expires_at=parse_datetime(data.get("expires_at")),
            verification_method=(
                str(data["verification_method"]) if data.get("verification_method") else None
            ),
            return_to=str(data["return_to"]) if data.get("return_to") else None,
            state_hash=str(data["state_hash"]) if data.get("state_hash") else None,
            last_attempt_at=parse_datetime(data.get("last_attempt_at")),
            last_error_code=str(data["last_error_code"]) if data.get("last_error_code") else None,
            recovery_status=str(data["recovery_status"]) if data.get("recovery_status") else None,
            auto_recovery_available=(
                bool(data["auto_recovery_available"])
                if isinstance(data.get("auto_recovery_available"), bool)
                else None
            ),
            auto_recovery_reason=(
                str(data["auto_recovery_reason"]) if data.get("auto_recovery_reason") else None
            ),
        )


@dataclass(frozen=True, slots=True)
class ChallengeInfo:
    challenge_id: str
    app_id: str
    domain: str
    method: str
    challenge_token: str | None = field(default=None, repr=False)
    expires_at: datetime | None = None
    verified_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class PreparedConnectionIntent:
    intent_id: str
    authorize_url: str
    expires_at: datetime | None = None
    operation_id: str | None = None


@dataclass(frozen=True, slots=True)
class RegistrationStatus:
    app_id: str
    status: str
    operation_id: str | None = None
    intent_id: str | None = None
    request_id: str | None = None
    authorize_url: str | None = None
    expires_at: datetime | None = None
    request_hash: str | None = None
    oauth_client_id: str | None = None
    requires_owner_confirmation: bool = False
    is_registered: bool = False
    auto_recovery_available: bool | None = None
    auto_recovery_reason: str | None = None


@dataclass(frozen=True, slots=True)
class ConnectionRequest:
    request_id: str
    app_id: str
    status: str
    request_type: str | None = None
    oauth_client_id: str | None = None
    approved_scopes: tuple[str, ...] = ()
    approved_permissions: tuple[str, ...] = ()
    operation_id: str | None = None
    intent_id: str | None = None
    authorize_url: str | None = None
    request_hash: str | None = None
    expires_at: datetime | None = None
    verification_method: str | None = None
    return_to: str | None = None
    state_hash: str | None = None
    last_attempt_at: datetime | None = None
    last_error_code: str | None = None
    recovery_status: str | None = None
    auto_recovery_available: bool | None = None
    auto_recovery_reason: str | None = None
    rejection_reason: str | None = None
    exchange_expires_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class ExchangedCredentials:
    client_id: str
    client_secret: SecretValue | None = field(default=None, repr=False)
    oauth_client_id: str | None = None
    client_type: str = "confidential"


CompatibilityStatus = Literal[
    "full",
    "partial",
    "missing_optional",
    "incompatible",
    "unknown",
]


@dataclass(frozen=True, slots=True)
class CompatibilityReport:
    status: CompatibilityStatus
    issuer: str
    auth_api_version: str | None = None
    integration_contract_version: str | None = None
    diagnostics_supported: bool = False
    data_deletion_supported: bool = False
    registration_recovery_supported: bool = False
    registration_recovery_version: str | None = None
    warnings: tuple[str, ...] = ()
    reason: str | None = None
