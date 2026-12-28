"""Shared BFF contract helpers for FastAPI, Django, and DRF adapters."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Mapping
from contextlib import suppress
from typing import Any
from urllib.parse import urlsplit

from ..config import AuthConfig
from ..exceptions import (
    AuthenticationError,
    AuthError,
    AuthUnavailableError,
    PermissionDeniedError,
    RegistrationError,
    RegistrationPendingError,
    StateError,
)
from ..models.registration import normalize_origin
from ..models.session import CookieSpec
from ..models.user import UserContext
from ..storage.crypto import redact_secrets

_ALLOWED_PROMPTS = frozenset({"none", "login", "consent", "select_account"})


def _oauth_cookie_name(config: AuthConfig, state: str) -> str:
    prefix = "__Host-" if config.cookie_secure else ""
    return f"{prefix}{config.cookie_name}-oauth-{state}"


def browser_authorization(config: AuthConfig) -> tuple[str, CookieSpec]:
    verifier = secrets.token_urlsafe(32)
    state = hashlib.sha256(verifier.encode("ascii")).hexdigest()
    return state, CookieSpec(
        name=_oauth_cookie_name(config, state),
        value=verifier,
        max_age=config.state_ttl_seconds,
        path="/",
        domain=None,
        secure=config.cookie_secure,
        httponly=True,
        samesite="lax",
    )


def require_browser_authorization(
    config: AuthConfig, state: str, cookies: Mapping[str, str]
) -> str:
    if re.fullmatch(r"[a-f0-9]{64}", state):
        name = _oauth_cookie_name(config, state)
        verifier = cookies.get(name, "")
        if re.fullmatch(r"[A-Za-z0-9_-]{43}", verifier):
            expected = hashlib.sha256(verifier.encode("ascii")).hexdigest()
            if hmac.compare_digest(state, expected):
                return name
    raise StateError("Authorization state is missing or belongs to another browser")


def validate_prompt(prompt: str | None) -> str | None:
    """Validate OIDC prompt parameter against standard OIDC values."""
    if not prompt:
        return None
    tokens = prompt.strip().split()
    if not tokens or any(tok not in _ALLOWED_PROMPTS for tok in tokens):
        return None
    if "none" in tokens and len(tokens) > 1:
        return None
    return " ".join(tokens)


def validate_return_url(return_to: str | None, config: AuthConfig) -> str:
    """Validate return_to against open-redirect attacks."""
    if not return_to:
        return "/"
    candidate = return_to.strip()
    if not candidate or any(ord(c) < 32 or ord(c) == 127 for c in candidate):
        return "/"
    if (
        candidate.startswith("/")
        and not candidate.startswith("//")
        and not candidate.startswith("/\\")
        and "\\" not in candidate.split("?", 1)[0].split("#", 1)[0]
    ):
        return candidate
    parsed = urlsplit(candidate)
    if parsed.username or parsed.password or "\\" in parsed.netloc or "\\" in parsed.path:
        return "/"
    if config.application_url:
        with suppress(Exception):
            if normalize_origin(candidate) == normalize_origin(config.application_url):
                return candidate
    if config.redirect_uri:
        with suppress(Exception):
            if normalize_origin(candidate) == normalize_origin(config.redirect_uri):
                return candidate
    if parsed.scheme or parsed.netloc:
        return "/"
    return "/"


def error_to_http_status(exc: AuthError) -> int:
    """Map any AuthError to the Fail-Closed HTTP status code (401, 403, or 503)."""
    if isinstance(exc, PermissionDeniedError):
        return 403
    if isinstance(exc, AuthenticationError):
        return 401
    if isinstance(exc, (AuthUnavailableError, RegistrationPendingError)):
        return 503
    if exc.status_code in (401, 403, 503):
        return int(exc.status_code)
    return 503


def error_payload(exc: AuthError) -> dict[str, Any]:
    """Safe, secret-free JSON error payload for BFF responses."""
    payload: dict[str, Any] = {
        "error": {
            "code": exc.code,
            "message": redact_secrets(str(exc)),
        }
    }
    if exc.correlation_id:
        payload["error"]["correlation_id"] = exc.correlation_id
    return payload


def user_profile_dict(user: UserContext) -> dict[str, Any]:
    """Serialize UserContext for BFF /auth/me without tokens or secrets."""
    return {
        "subject": user.subject,
        "issuer": user.issuer,
        "name": user.name,
        "preferred_username": user.preferred_username,
        "display_name": user.display_name,
        "email": user.email,
        "email_verified": user.email_verified,
        "picture": user.picture,
        "role": user.role,
        "roles": list(user.roles),
        "permissions": list(user.permissions),
        "profile_version": user.profile_version,
        "updated_at": user.updated_at.isoformat() if user.updated_at else None,
        "profile_url": user.profile_url,
    }


def user_menu_dict(
    user: UserContext,
    *,
    edit_profile_url: str | None = None,
    avatar_url: str | None = None,
    role_label: str | None = None,
) -> dict[str, Any]:
    """UI-oriented profile fields for application shells (name, role, avatar, edit, logout)."""
    roles = list(user.roles)
    label = role_label
    if label is None:
        if user.role == "owner" or "owner" in roles:
            label = "Владелец"
        elif user.role:
            label = user.role
        else:
            label = "Учётная запись"
    return {
        "display_name": user.display_name,
        "role": user.role,
        "roles": roles,
        "role_label": label,
        "avatar_url": avatar_url if avatar_url is not None else user.picture,
        "edit_profile_url": edit_profile_url if edit_profile_url is not None else user.profile_url,
        "subject": user.subject,
        "profile_version": user.profile_version,
    }


def registration_status_dict(
    config: AuthConfig,
    state: Any,
    *,
    last_error: str | None = None,
    unavailable: bool = False,
) -> dict[str, Any]:
    """Compute unified adapter registration status without exposing secrets."""
    if unavailable:
        status = "unavailable"
    elif last_error:
        status = "error"
    elif not config.application_slug and not config.client_id:
        status = "unconfigured"
    elif config.client_id and (config.client_type == "public" or config.client_secret is not None):
        status = "ready"
    elif state is not None and state.status in {"pending", "approved", "rejected"}:
        status = str(state.status)
    else:
        status = "registration_required"
    return {
        "status": status,
        "application_slug": config.application_slug,
        "client_id": config.client_id,
        "client_type": config.client_type,
        "request_id": getattr(state, "request_id", None) if state else None,
        "error": last_error,
    }


def safe_registration_status(auth_client: Any) -> dict[str, Any]:
    try:
        state = auth_client.credentials.load()
        return registration_status_dict(auth_client.config, state)
    except AuthUnavailableError:
        return registration_status_dict(auth_client.config, None, unavailable=True)
    except RegistrationError as exc:
        return registration_status_dict(auth_client.config, None, last_error=exc.code)


async def async_safe_registration_status(auth_client: Any) -> dict[str, Any]:
    try:
        state = await auth_client.credentials.aload()
        return registration_status_dict(auth_client.config, state)
    except AuthUnavailableError:
        return registration_status_dict(auth_client.config, None, unavailable=True)
    except RegistrationError as exc:
        return registration_status_dict(auth_client.config, None, last_error=exc.code)
