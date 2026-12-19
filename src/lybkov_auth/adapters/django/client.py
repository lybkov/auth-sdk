"""Django settings loader and lazy singleton AuthClient / AsyncAuthClient."""

from __future__ import annotations

import threading
from typing import Any

from django.conf import settings

from ...async_client import AsyncAuthClient
from ...client import AuthClient
from ...config import PRODUCTION_ISSUER, AuthConfig, SecretValue
from ...exceptions import ConfigurationError

_LOCK = threading.Lock()
_SYNC_CLIENT: AuthClient | None = None
_ASYNC_CLIENT: AsyncAuthClient | None = None


def get_django_config() -> AuthConfig:
    raw = getattr(settings, "LYBKOV_AUTH", None)
    if isinstance(raw, AuthConfig):
        return raw
    if not isinstance(raw, dict):
        raise ConfigurationError("settings.LYBKOV_AUTH must be a dict or AuthConfig")

    def _opt(key: str) -> Any:
        return raw.get(key) if key in raw else raw.get(key.lower())

    secret_val = _opt("CLIENT_SECRET")
    secret = (
        secret_val
        if isinstance(secret_val, SecretValue)
        else (SecretValue(str(secret_val)) if secret_val else None)
    )
    storage_key = _opt("STORAGE_ENCRYPTION_KEY")
    return AuthConfig(
        issuer=str(_opt("ISSUER") or PRODUCTION_ISSUER),
        application_slug=_opt("APPLICATION_SLUG"),
        application_name=_opt("APPLICATION_NAME"),
        application_url=_opt("APPLICATION_URL"),
        application_version=_opt("APPLICATION_VERSION"),
        client_id=_opt("CLIENT_ID"),
        client_secret=secret,
        client_type=_opt("CLIENT_TYPE") or "confidential",
        redirect_uri=_opt("REDIRECT_URI"),
        post_logout_redirect_uri=_opt("POST_LOGOUT_REDIRECT_URI"),
        backchannel_logout_uri=_opt("BACKCHANNEL_LOGOUT_URI"),
        data_deletion_handler_uri=_opt("DATA_DELETION_HANDLER_URI"),
        scopes=tuple(_opt("SCOPES") or ("openid", "profile")),
        access_mode=_opt("ACCESS_MODE") or "multi_user",
        credentials_store=_opt("CREDENTIALS_STORE"),
        session_store=_opt("SESSION_STORE"),
        storage_encryption_key=SecretValue(storage_key)
        if isinstance(storage_key, str)
        else storage_key,
        diagnostics_enabled=bool(
            _opt("DIAGNOSTICS_ENABLED") if _opt("DIAGNOSTICS_ENABLED") is not None else True
        ),
        verify_tls=bool(_opt("VERIFY_TLS") if _opt("VERIFY_TLS") is not None else True),
        cookie_secure=bool(_opt("COOKIE_SECURE") if _opt("COOKIE_SECURE") is not None else True),
        allow_private_network=bool(_opt("ALLOW_PRIVATE_NETWORK") or False),
    )


def get_django_auth(*, transport: Any = None, session_store: Any = None) -> AuthClient:
    global _SYNC_CLIENT
    with _LOCK:
        if _SYNC_CLIENT is None:
            _SYNC_CLIENT = AuthClient(
                get_django_config(),
                session_store=session_store,
                transport=transport,
            )
        return _SYNC_CLIENT


def get_django_async_auth(*, transport: Any = None, session_store: Any = None) -> AsyncAuthClient:
    global _ASYNC_CLIENT
    with _LOCK:
        if _ASYNC_CLIENT is None:
            _ASYNC_CLIENT = AsyncAuthClient(
                get_django_config(),
                session_store=session_store,
                transport=transport,
            )
        return _ASYNC_CLIENT


def reset_django_auth() -> None:
    """Close and clear cached Django SDK clients (useful in tests)."""
    global _SYNC_CLIENT, _ASYNC_CLIENT
    with _LOCK:
        if _SYNC_CLIENT is not None:
            _SYNC_CLIENT.close()
            _SYNC_CLIENT = None
        _ASYNC_CLIENT = None
