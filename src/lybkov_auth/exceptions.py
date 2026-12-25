"""Typed exception hierarchy for lybkov-auth.

Error messages never include access tokens, refresh tokens, client secrets,
PKCE verifiers, private keys, or raw HTTP response bodies.
"""

from __future__ import annotations

import re
from typing import Any

_SECRET_PATTERNS = (
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-~+/]+=*", re.IGNORECASE),
    re.compile(r"(Basic\s+)[A-Za-z0-9+/=]+", re.IGNORECASE),
    re.compile(r"apat_v\d+_[A-Za-z0-9_]+"),
    re.compile(
        r"((?:client_secret|refresh_token|access_token|id_token|code_verifier)=)[^&\s]+",
        re.IGNORECASE,
    ),
    re.compile(
        r'("(?:client_secret|refresh_token|access_token|id_token|code_verifier|d)"\s*:\s*)'
        r'"(?:\\.|[^"\\])*"',
        re.IGNORECASE,
    ),
    re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----"),
)


def redact_secrets(text: str) -> str:
    """Remove common token/secret patterns from log or diagnostic strings."""
    result = text
    for pattern in _SECRET_PATTERNS:
        if pattern.groups >= 1:
            result = pattern.sub(r"\1[REDACTED]", result)
        else:
            result = pattern.sub("[REDACTED]", result)
    return result


class AuthError(Exception):
    """Base exception for all lybkov-auth SDK errors."""

    code: str = "auth_error"
    status_code: int | None = None

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        status_code: int | None = None,
        correlation_id: str | None = None,
        retry_after: float | None = None,
        reason: str | None = None,
    ) -> None:
        super().__init__(redact_secrets(message))
        if code is not None:
            self.code = code
        if status_code is not None:
            self.status_code = status_code
        self.correlation_id = correlation_id
        self.retry_after = retry_after
        self.reason = reason


# Alias for migration/backwards-readability
AuthSDKError = AuthError


class ConfigurationError(AuthError):
    """Invalid or incomplete SDK configuration."""

    code = "configuration_error"


class ClientConfigurationError(ConfigurationError):
    """OAuth client credentials or configuration rejected by Auth (e.g. invalid_client)."""

    code = "invalid_client"
    status_code = 503


class RegistrationError(AuthError):
    """Application auto-registration or connect-intent failure."""

    code = "registration_error"


class RegistrationPendingError(RegistrationError):
    """Application registration is still awaiting owner approval."""

    code = "registration_pending"


class CredentialsError(AuthError):
    """Credentials loading, exchange, recovery, or rotation failed."""

    code = "credentials_error"


class AuthenticationError(AuthError):
    """Missing, invalid, expired, or revoked authentication (HTTP 401)."""

    code = "authentication_required"
    status_code = 401


class PermissionDeniedError(AuthError):
    """Authenticated caller lacks required scopes, role, or permissions (HTTP 403)."""

    code = "permission_denied"
    status_code = 403

    def __init__(
        self,
        message: str = "Permission denied",
        *,
        code: str | None = None,
        status_code: int | None = 403,
        correlation_id: str | None = None,
        missing_scopes: tuple[str, ...] = (),
        missing_permissions: tuple[str, ...] = (),
    ) -> None:
        super().__init__(
            message,
            code=code,
            status_code=status_code,
            correlation_id=correlation_id,
        )
        self.missing_scopes = missing_scopes
        self.missing_permissions = missing_permissions


AuthorizationError = PermissionDeniedError


class SessionExpiredError(AuthenticationError):
    """Local or central session is missing, expired, or revoked."""

    code = "session_expired"
    status_code = 401


class SessionNotFoundError(SessionExpiredError):
    code = "session_not_found"


class SessionFixationError(AuthenticationError):
    code = "session_fixation"


class SessionRotationConflictError(AuthError):
    code = "session_rotation_conflict"


class SessionRotationUncertainError(SessionExpiredError):
    """Refresh rotation may have succeeded; old refresh token must not be reused."""

    code = "session_rotation_uncertain"


class AuthUnavailableError(AuthError):
    """Central Auth service is unreachable or failed; fail closed (HTTP 503)."""

    code = "auth_unavailable"
    status_code = 503


class RateLimitError(AuthUnavailableError):
    """Auth rate limit exceeded (upstream HTTP 429 -> Fail Closed HTTP 503)."""

    code = "rate_limited"
    status_code = 503
    upstream_status_code = 429


class CompatibilityError(AuthError):
    """Server contract version is critically incompatible with this SDK."""

    code = "compatibility_error"


class StorageError(AuthError):
    """Storage adapter read/write/lock failure."""

    code = "storage_error"


class StateConflictError(StorageError):
    """Optimistic concurrency (CAS) version mismatch in storage."""

    code = "state_conflict"


class DataDeletionError(AuthError):
    """Data Deletion Contract 1.0 verification or reporting error."""

    code = "data_deletion_error"


class DiagnosticsError(AuthError):
    """Diagnostic Contract 1.0 reporting error."""

    code = "diagnostics_error"


class TokenValidationError(AuthenticationError):
    code = "invalid_token"


class OAuthFlowError(AuthError):
    code = "oauth_error"


class StateError(OAuthFlowError):
    code = "invalid_state"


class ReplayDetectedError(OAuthFlowError):
    code = "replay_detected"


class CSRFError(PermissionDeniedError):
    code = "csrf_denied"


class BackChannelLogoutError(TokenValidationError):
    code = "invalid_logout_token"


class BackChannelUnavailableError(AuthUnavailableError):
    code = "backchannel_unavailable"


class ResponseValidationError(AuthUnavailableError):
    code = "invalid_upstream_response"


def extract_error_code(payload: Any) -> str | None:
    """Safely extract a machine-readable error code from a JSON response dict."""
    if not isinstance(payload, dict):
        return None
    err = payload.get("error")
    if isinstance(err, str) and err:
        return err
    if isinstance(err, dict):
        code = err.get("code")
        if isinstance(code, str) and code:
            return code
    detail = payload.get("detail")
    if isinstance(detail, dict):
        code = detail.get("code")
        if isinstance(code, str) and code:
            return code
    return None


def error_from_status(
    status_code: int,
    payload: Any = None,
    *,
    correlation_id: str | None = None,
) -> AuthError:
    """Map an Auth HTTP status code to a typed AuthError without leaking bodies."""
    code = extract_error_code(payload)
    if status_code == 401:
        return AuthenticationError(
            "Authentication required",
            code=code or "unauthenticated",
            correlation_id=correlation_id,
        )
    if status_code == 403:
        return PermissionDeniedError(
            "Permission denied",
            code=code or "forbidden",
            correlation_id=correlation_id,
        )
    if status_code == 429:
        retry_raw = payload.get("retry_after") if isinstance(payload, dict) else None
        retry_after = float(retry_raw) if isinstance(retry_raw, (int, float)) else None
        return RateLimitError(
            "Rate limited",
            code=code or "rate_limited",
            correlation_id=correlation_id,
            retry_after=retry_after,
        )
    if status_code in (502, 503, 504):
        return AuthUnavailableError(
            "Auth is unavailable",
            code=code or "service_unavailable",
            correlation_id=correlation_id,
            reason=f"upstream_{status_code}",
        )
    return AuthUnavailableError(
        f"Unexpected Auth response (HTTP {status_code})",
        code=code or "unexpected_status",
        correlation_id=correlation_id,
    )
