"""Shared Refresh Recovery coordination helpers for Sync and Async SessionManager."""

from __future__ import annotations

import random
import secrets
from typing import Any

from ..config import AuthConfig
from ..credentials.pop import sign_refresh_recovery_proof
from ..exceptions import CredentialsError, RateLimitError

REFRESH_RECOVERY_PROTOCOL_VERSION = "1.0"


def store_supports_refresh_recovery(store: Any) -> bool:
    """Return True only when the session store explicitly guarantees durable recovery."""
    return bool(getattr(store, "supports_durable_refresh_recovery", False))


def new_operation_id() -> str:
    """Generate a cryptographically random Idempotency-Key (43 ASCII chars)."""
    return secrets.token_urlsafe(32)


def can_sign_recovery_proof(config: AuthConfig) -> bool:
    return bool(config.instance_private_jwk or config.client_secret is not None)


def build_recovery_proof(
    config: AuthConfig,
    *,
    operation_id: str,
    refresh_token: str,
) -> tuple[str, str]:
    secret_val = (
        config.client_secret.get_secret_value()
        if config.client_secret is not None
        else None
    )
    if not config.client_id:
        raise CredentialsError("client_id is required for Refresh Recovery")
    return sign_refresh_recovery_proof(
        client_id=config.effective_client_id,
        operation_id=operation_id,
        refresh_token=refresh_token,
        instance_private_jwk=config.instance_private_jwk,
        client_secret=secret_val,
    )


def retry_delay_seconds(
    config: AuthConfig,
    attempt: int,
    exc: Exception,
) -> float:
    if isinstance(exc, RateLimitError) and exc.retry_after is not None and exc.retry_after > 0:
        return min(float(exc.retry_after), float(config.refresh_recovery_backoff_max_seconds))
    base = max(0.01, float(config.refresh_recovery_backoff_base_seconds))
    cap = max(base, float(config.refresh_recovery_backoff_max_seconds))
    delay = min(cap, base * (2**attempt))
    jitter = random.uniform(0.0, min(base, delay * 0.25))  # noqa: S311
    return float(min(cap, delay + jitter))
