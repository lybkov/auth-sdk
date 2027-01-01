"""Immutable SDK configuration with strict security validation."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from ._version import __version__
from .exceptions import ClientConfigurationError, ConfigurationError, RegistrationPendingError

PRODUCTION_ISSUER = "https://auth.lybkov.ru"
DEFAULT_LOCAL_SESSION_TTL_SECONDS = 30 * 86400
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
_SAME_SITE_VALUES = {"lax", "strict", "none"}
_ACCESS_MODES = {"owner_only", "multi_user"}


class SecretValue:
    """A string secret whose repr and str are always redacted."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str) or not value:
            raise ConfigurationError("secret must be a non-empty string")
        self._value = value

    def get_secret_value(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "SecretValue('***')"

    def __str__(self) -> str:
        return "***"

    def __eq__(self, other: object) -> bool:
        if isinstance(other, SecretValue):
            return self._value == other._value
        return False

    def __hash__(self) -> int:
        return hash(self._value)


def _bool(value: str) -> bool:
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ConfigurationError(f"invalid boolean value: {value!r}")


_PROXY_SCHEMES = {"http", "https", "socks5", "socks5h"}


def _validate_http_url(value: str, name: str, *, allow_fragment: bool = False) -> str:
    candidate = value.strip()
    parsed = urlsplit(candidate)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ConfigurationError(f"{name} must be an absolute http(s) URL")
    if parsed.username or parsed.password:
        raise ConfigurationError(f"{name} must not contain credentials")
    if not allow_fragment and parsed.fragment:
        raise ConfigurationError(f"{name} must not contain a fragment")
    return candidate


def _validate_proxy_url(value: str, name: str) -> str:
    candidate = value.strip()
    if any(ch in candidate for ch in ("\r", "\n", "\x00")):
        raise ConfigurationError(f"{name} contains invalid control characters")
    parsed = urlsplit(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in _PROXY_SCHEMES or not parsed.hostname:
        raise ConfigurationError(
            f"{name} must use http, https, socks5, or socks5h with a valid host"
        )
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ConfigurationError(f"{name} must not contain path, query, or fragment")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigurationError(f"{name} has an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ConfigurationError(f"{name} port must be between 1 and 65535")
    return candidate


def _normalize_issuer(value: str) -> str:
    candidate = value.strip().rstrip("/")
    parsed = urlsplit(candidate)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ConfigurationError("issuer must be an absolute http(s) URL")
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ConfigurationError("issuer must not contain credentials, query, or fragment")
    return candidate


def is_local_url(url: str) -> bool:
    return (urlsplit(url).hostname or "").lower() in _LOCAL_HOSTS


@dataclass(frozen=True, slots=True)
class AuthConfig:
    """Configuration for AuthClient and AsyncAuthClient."""

    issuer: str = PRODUCTION_ISSUER
    application_slug: str | None = None
    application_name: str | None = None
    application_url: str | None = None
    application_version: str | None = None
    application_description: str = ""
    client_id: str | None = None
    client_secret: SecretValue | None = field(default=None, repr=False)
    client_type: Literal["confidential", "public"] = "confidential"
    redirect_uri: str | None = None
    post_logout_redirect_uri: str | None = None
    backchannel_logout_uri: str | None = None
    data_deletion_handler_uri: str | None = None
    scopes: tuple[str, ...] = ("openid", "profile")
    permissions: tuple[tuple[str, str], ...] = ()
    access_mode: Literal["owner_only", "owner-only", "multi_user", "multi-user"] = "multi_user"
    credentials_store: str | Path | None = None
    session_store: str | None = None
    storage_encryption_key: SecretValue | bytes | None = field(default=None, repr=False)
    diagnostics_enabled: bool = True
    diagnostics_interval: float = 300.0
    timeout: float = 5.0
    access_timeout: float = 3.0
    access_operation_timeout: float = 8.0
    access_retries: int = 1
    access_retry_delay_seconds: float = 0.3
    access_cache_enabled: bool = False
    access_cache_ttl_seconds: float = 15.0
    access_cache_max_entries: int = 1024
    proxy: str | None = field(default=None, repr=False)
    trust_proxy: bool = False
    verify_tls: bool = True
    token_endpoint_auth_method: Literal["client_secret_basic", "client_secret_post", "none"] = (
        "client_secret_basic"
    )
    discovery_ttl_seconds: float = 300.0
    jwks_ttl_seconds: float = 300.0
    clock_skew_seconds: int = 60
    state_ttl_seconds: int = 300
    logout_token_max_age_seconds: int = 300
    local_session_ttl_seconds: int = DEFAULT_LOCAL_SESSION_TTL_SECONDS
    local_session_idle_ttl_seconds: int | None = None
    refresh_lock_ttl_seconds: float = 30.0
    refresh_lock_wait_seconds: float = 20.0
    refresh_lock_poll_seconds: float = 0.05
    refresh_recovery_enabled: bool = True
    refresh_recovery_max_attempts: int = 3
    refresh_recovery_backoff_base_seconds: float = 0.05
    refresh_recovery_backoff_max_seconds: float = 1.0
    instance_private_jwk: Mapping[str, Any] | None = field(default=None, repr=False)
    cookie_name: str = "lybkov_auth_session"
    csrf_cookie_name: str = "lybkov_auth_csrf"
    csrf_header_name: str = "X-CSRF-Token"
    cookie_secure: bool = True
    cookie_httponly: bool = True
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    cookie_path: str = "/"
    cookie_domain: str | None = None
    access_validation_url: str | None = None
    backchannel_max_replay_seconds: int = 86400
    max_response_bytes: int = 262_144
    max_avatar_bytes: int = 5_242_880
    allow_private_network: bool = False
    allowed_local_hosts: tuple[str, ...] = ()
    connect_timeout: float = 2.0
    read_timeout: float = 5.0
    write_timeout: float = 5.0
    pool_timeout: float = 2.0
    user_agent: str = f"lybkov-auth/{__version__}"
    _allowed_algorithms: tuple[str, ...] = field(default=("RS256",), repr=False)

    def __post_init__(self) -> None:
        issuer = _normalize_issuer(self.issuer)
        object.__setattr__(self, "issuer", issuer)

        if self.application_slug is not None and not self.application_slug.strip():
            raise ConfigurationError("application_slug must be a non-empty string")
        if self.application_name is not None and not self.application_name.strip():
            raise ConfigurationError("application_name must be a non-empty string")
        if self.application_url is not None:
            _validate_http_url(self.application_url, "application_url")

        if self.client_id is not None and (not self.client_id or len(self.client_id) > 255):
            raise ConfigurationError("client_id must be a non-empty string up to 255 chars")
        if self.client_secret is not None and not isinstance(self.client_secret, SecretValue):
            raise ConfigurationError("client_secret must be SecretValue")

        if self.client_type not in {"confidential", "public"}:
            raise ConfigurationError("client_type must be 'confidential' or 'public'")

        if self.token_endpoint_auth_method not in {
            "client_secret_basic",
            "client_secret_post",
            "none",
        }:
            raise ConfigurationError("unsupported token_endpoint_auth_method")
        if self.client_type == "public" and self.token_endpoint_auth_method != "none":
            object.__setattr__(self, "token_endpoint_auth_method", "none")

        if self.redirect_uri is not None:
            _validate_http_url(self.redirect_uri, "redirect_uri")
        if self.post_logout_redirect_uri is not None:
            _validate_http_url(self.post_logout_redirect_uri, "post_logout_redirect_uri")
        if self.backchannel_logout_uri is not None:
            _validate_http_url(self.backchannel_logout_uri, "backchannel_logout_uri")
        if self.data_deletion_handler_uri is not None:
            _validate_http_url(self.data_deletion_handler_uri, "data_deletion_handler_uri")

        if not self.scopes or any(not scope or " " in scope for scope in self.scopes):
            raise ConfigurationError("scopes must be non-empty strings without spaces")
        normalized_access_mode = self.access_mode.replace("-", "_")
        if normalized_access_mode not in _ACCESS_MODES:
            raise ConfigurationError("access_mode must be 'owner_only' or 'multi_user'")
        if normalized_access_mode != self.access_mode:
            object.__setattr__(self, "access_mode", normalized_access_mode)

        if (
            self.token_endpoint_auth_method != "none"
            and self.client_id is not None
            and self.client_id != "pending"
            and self.client_secret is None
        ):
            raise ConfigurationError("client_secret is required for confidential clients")
        if self.token_endpoint_auth_method == "none" and self.redirect_uri is None:
            # Allow pending public registration if application_url is provided; otherwise require
            if self.application_url is None and self.client_id is not None:
                raise ConfigurationError("public clients require redirect_uri")

        for value, name, maximum in (
            (self.timeout, "timeout", 30.0),
            (self.access_timeout, "access_timeout", 30.0),
            (self.access_operation_timeout, "access_operation_timeout", 60.0),
            (self.connect_timeout, "connect_timeout", 30.0),
            (self.read_timeout, "read_timeout", 30.0),
            (self.write_timeout, "write_timeout", 30.0),
            (self.pool_timeout, "pool_timeout", 30.0),
            (self.discovery_ttl_seconds, "discovery_ttl_seconds", 3600.0),
            (self.jwks_ttl_seconds, "jwks_ttl_seconds", 3600.0),
            (self.refresh_lock_ttl_seconds, "refresh_lock_ttl_seconds", 300.0),
            (self.refresh_lock_wait_seconds, "refresh_lock_wait_seconds", 60.0),
            (self.refresh_lock_poll_seconds, "refresh_lock_poll_seconds", 1.0),
        ):
            if not 0 < value <= maximum:
                raise ConfigurationError(f"{name} must be in (0, {maximum}]")

        if self.access_operation_timeout < self.access_timeout:
            raise ConfigurationError("access_operation_timeout must be >= access_timeout")
        if not 0 <= self.access_retries <= 5:
            raise ConfigurationError("access_retries must be in [0, 5]")
        if not 0.0 <= self.access_retry_delay_seconds <= 10.0:
            raise ConfigurationError("access_retry_delay_seconds must be in [0.0, 10.0]")
        if not 0.0 <= self.access_cache_ttl_seconds <= 60.0:
            raise ConfigurationError("access_cache_ttl_seconds must be in [0.0, 60.0]")
        if self.access_cache_max_entries < 1:
            raise ConfigurationError("access_cache_max_entries must be >= 1")

        if self.diagnostics_interval < 30.0:
            raise ConfigurationError("diagnostics_interval must be >= 30.0 seconds")
        if self.refresh_lock_ttl_seconds <= self.timeout:
            raise ConfigurationError("refresh_lock_ttl_seconds must exceed timeout")

        for value, name in (
            (self.state_ttl_seconds, "state_ttl_seconds"),
            (self.logout_token_max_age_seconds, "logout_token_max_age_seconds"),
            (self.local_session_ttl_seconds, "local_session_ttl_seconds"),
            (self.backchannel_max_replay_seconds, "backchannel_max_replay_seconds"),
            (self.max_response_bytes, "max_response_bytes"),
            (self.max_avatar_bytes, "max_avatar_bytes"),
        ):
            if value <= 0:
                raise ConfigurationError(f"{name} must be positive")
        if (
            self.local_session_idle_ttl_seconds is not None
            and self.local_session_idle_ttl_seconds <= 0
        ):
            raise ConfigurationError("local_session_idle_ttl_seconds must be positive")

        if self.cookie_samesite not in _SAME_SITE_VALUES:
            raise ConfigurationError("cookie_samesite must be lax, strict, or none")
        if self.cookie_samesite == "none" and not self.cookie_secure:
            raise ConfigurationError("SameSite=None requires Secure cookies")

        local = is_local_url(issuer)
        if issuer == PRODUCTION_ISSUER:
            if not self.verify_tls or not self.cookie_secure:
                raise ConfigurationError("production requires TLS verification and Secure cookies")
            if self.redirect_uri is not None and urlsplit(self.redirect_uri).scheme != "https":
                raise ConfigurationError("production redirect_uri must use HTTPS")
        if not self.verify_tls and not local:
            raise ConfigurationError("TLS verification may be disabled only for localhost")
        if urlsplit(issuer).scheme != "https" and not local:
            raise ConfigurationError("non-local issuers must use HTTPS")
        if self.allow_private_network and not local:
            raise ConfigurationError("allow_private_network is only permitted for local issuers")

        if self.proxy is not None:
            _validate_proxy_url(self.proxy, "proxy")
        if self.access_validation_url is not None:
            _validate_http_url(self.access_validation_url, "access_validation_url")

        if not self._allowed_algorithms or any(alg != "RS256" for alg in self._allowed_algorithms):
            raise ConfigurationError("only RS256 ID/logout/deletion token signatures are supported")

    @property
    def has_valid_client_id(self) -> bool:
        return bool(
            self.client_id
            and self.client_id.strip()
            and self.client_id.strip().lower() != "pending"
        )

    def require_client_id(self) -> str:
        """Return a registered client_id or raise a structured error if pending/missing."""
        if not self.has_valid_client_id:
            if self.application_slug or (
                self.client_id and self.client_id.strip().lower() == "pending"
            ):
                raise RegistrationPendingError(
                    "Application OAuth client_id is pending registration approval",
                    code="registration_pending",
                    status_code=503,
                )
            raise ClientConfigurationError(
                "OAuth client_id is required before starting authorization",
                code="invalid_client",
                status_code=503,
            )
        assert self.client_id is not None
        return self.client_id.strip()

    @property
    def effective_client_id(self) -> str:
        return self.client_id or "pending"

    @property
    def discovery_url(self) -> str:
        return f"{self.issuer}/.well-known/openid-configuration"

    @property
    def access_url(self) -> str:
        return self.access_validation_url or f"{self.issuer}/api/v1/access/validate"

    @classmethod
    def from_env(
        cls,
        prefix: str = "LYBKOV_AUTH_",
        environ: Mapping[str, str] | None = None,
    ) -> AuthConfig:
        """Build AuthConfig from environment variables without echoing secrets."""
        values = os.environ if environ is None else environ

        def optional(name: str) -> str | None:
            raw = values.get(prefix + name)
            return raw.strip() if raw and raw.strip() else None

        issuer = optional("ISSUER") or PRODUCTION_ISSUER
        scopes_raw = values.get(prefix + "SCOPES", "openid profile")
        scopes = tuple(s for s in scopes_raw.split() if s)
        secret_raw = optional("CLIENT_SECRET")
        verify_tls_raw = optional("VERIFY_TLS")
        cookie_secure_raw = optional("COOKIE_SECURE")
        diag_enabled_raw = optional("DIAGNOSTICS_ENABLED")
        timeout_raw = optional("TIMEOUT")
        access_timeout_raw = optional("ACCESS_TIMEOUT")
        access_op_timeout_raw = optional("ACCESS_OPERATION_TIMEOUT")
        access_retries_raw = optional("ACCESS_RETRIES")
        access_retry_delay_raw = optional("ACCESS_RETRY_DELAY_SECONDS")
        access_cache_enabled_raw = optional("ACCESS_CACHE_ENABLED")
        access_cache_ttl_raw = optional("ACCESS_CACHE_TTL_SECONDS")
        access_cache_max_raw = optional("ACCESS_CACHE_MAX_ENTRIES")
        diag_interval_raw = optional("DIAGNOSTICS_INTERVAL")
        client_type_raw = optional("CLIENT_TYPE") or "confidential"
        auth_method_raw = optional("TOKEN_ENDPOINT_AUTH_METHOD") or (
            "none" if client_type_raw == "public" else "client_secret_basic"
        )
        access_mode_raw = optional("ACCESS_MODE") or "multi_user"
        samesite_raw = (optional("COOKIE_SAMESITE") or "lax").lower()
        local_session_ttl_raw = optional("LOCAL_SESSION_TTL_SECONDS")
        local_session_idle_ttl_raw = optional("LOCAL_SESSION_IDLE_TTL_SECONDS")

        storage_key = optional("STORAGE_ENCRYPTION_KEY")
        return cls(
            issuer=issuer,
            application_slug=optional("APPLICATION_SLUG"),
            application_name=optional("APPLICATION_NAME"),
            application_url=optional("APPLICATION_URL"),
            application_version=optional("APPLICATION_VERSION"),
            application_description=optional("APPLICATION_DESCRIPTION") or "",
            client_id=optional("CLIENT_ID"),
            client_secret=SecretValue(secret_raw) if secret_raw else None,
            client_type=client_type_raw,  # type: ignore[arg-type]
            redirect_uri=optional("REDIRECT_URI"),
            post_logout_redirect_uri=optional("POST_LOGOUT_REDIRECT_URI"),
            backchannel_logout_uri=optional("BACKCHANNEL_LOGOUT_URI"),
            data_deletion_handler_uri=optional("DATA_DELETION_HANDLER_URI"),
            scopes=scopes,
            access_mode=access_mode_raw,  # type: ignore[arg-type]
            credentials_store=optional("CREDENTIALS_STORE"),
            session_store=optional("SESSION_STORE"),
            storage_encryption_key=SecretValue(storage_key) if storage_key else None,
            diagnostics_enabled=_bool(diag_enabled_raw) if diag_enabled_raw else True,
            diagnostics_interval=float(diag_interval_raw) if diag_interval_raw else 300.0,
            timeout=float(timeout_raw) if timeout_raw else 5.0,
            access_timeout=float(access_timeout_raw) if access_timeout_raw else 3.0,
            access_operation_timeout=float(access_op_timeout_raw) if access_op_timeout_raw else 8.0,
            access_retries=int(access_retries_raw) if access_retries_raw else 1,
            access_retry_delay_seconds=(
                float(access_retry_delay_raw) if access_retry_delay_raw else 0.3
            ),
            access_cache_enabled=(
                _bool(access_cache_enabled_raw) if access_cache_enabled_raw else False
            ),
            access_cache_ttl_seconds=(
                float(access_cache_ttl_raw) if access_cache_ttl_raw else 15.0
            ),
            access_cache_max_entries=(
                int(access_cache_max_raw) if access_cache_max_raw else 1024
            ),
            proxy=optional("PROXY"),
            trust_proxy=_bool(optional("TRUST_PROXY") or "false"),
            verify_tls=_bool(verify_tls_raw) if verify_tls_raw else True,
            token_endpoint_auth_method=auth_method_raw,  # type: ignore[arg-type]
            local_session_ttl_seconds=(
                int(local_session_ttl_raw)
                if local_session_ttl_raw is not None
                else DEFAULT_LOCAL_SESSION_TTL_SECONDS
            ),
            local_session_idle_ttl_seconds=(
                int(local_session_idle_ttl_raw)
                if local_session_idle_ttl_raw is not None
                else None
            ),
            cookie_secure=_bool(cookie_secure_raw) if cookie_secure_raw else True,
            cookie_samesite=samesite_raw,  # type: ignore[arg-type]
        )
