"""Fail-closed online access validation against POST /api/v1/access/validate."""

from __future__ import annotations

import asyncio
import hashlib
import threading
from contextlib import suppress
from typing import Any

import httpx

from ..config import AuthConfig, SecretValue
from ..exceptions import (
    AuthenticationError,
    ConfigurationError,
    PermissionDeniedError,
    ResponseValidationError,
    error_from_status,
)
from ..models.user import AccessDecision
from ..transport import AsyncTransport, SyncTransport, extract_correlation_id


def _basic_auth(config: AuthConfig) -> httpx.BasicAuth:
    if config.token_endpoint_auth_method == "none" or config.client_type == "public":
        raise PermissionDeniedError(
            "Public clients cannot call online access validation",
            code="public_client_forbidden",
        )
    secret = config.client_secret
    if not isinstance(secret, SecretValue) or not config.client_id:
        raise ConfigurationError(
            "Online access validation requires confidential client credentials"
        )
    return httpx.BasicAuth(config.client_id, secret.get_secret_value())


def _build_payload(
    token: str,
    token_type_hint: str | None,
    required_scopes: tuple[str, ...],
    required_permissions: tuple[str, ...],
) -> dict[str, Any]:
    if not token or len(token) > 8192:
        raise AuthenticationError("Invalid access token")
    payload: dict[str, Any] = {
        "token": token,
        "required_scopes": list(required_scopes),
        "required_permissions": list(required_permissions),
    }
    if token_type_hint is not None:
        payload["token_type_hint"] = token_type_hint
    return payload


def _single_flight_key(
    config: AuthConfig,
    token: str,
    token_type_hint: str | None,
    required_scopes: tuple[str, ...],
    required_permissions: tuple[str, ...],
) -> tuple[str, str, str, str | None, tuple[str, ...], tuple[str, ...]]:
    token_digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return (
        config.issuer,
        config.effective_client_id,
        token_digest,
        token_type_hint,
        tuple(required_scopes),
        tuple(required_permissions),
    )


def _parse_decision(response: httpx.Response, *, issuer: str) -> AccessDecision:
    corr_id = extract_correlation_id(response)
    if response.status_code != 200:
        payload: Any = None
        with suppress(ValueError):
            payload = response.json()
        if (
            response.status_code == 429
            and isinstance(payload, dict)
            and "retry_after" not in payload
        ):
            raw_ra = response.headers.get("Retry-After")
            if raw_ra:
                with suppress(ValueError):
                    payload["retry_after"] = float(raw_ra.strip())
        elif response.status_code == 429 and payload is None:
            raw_ra = response.headers.get("Retry-After")
            if raw_ra:
                with suppress(ValueError):
                    payload = {"retry_after": float(raw_ra.strip())}
        # 429 and 5xx must fail closed with 503/429
        raise error_from_status(response.status_code, payload, correlation_id=corr_id)
    try:
        data = response.json()
    except ValueError:
        raise ResponseValidationError(
            "Access validation returned non-JSON", correlation_id=corr_id
        ) from None
    if not isinstance(data, dict):
        raise ResponseValidationError(
            "Access validation returned invalid JSON", correlation_id=corr_id
        )
    try:
        return AccessDecision.from_response(data, issuer=issuer)
    except (ValueError, KeyError, TypeError):
        raise ResponseValidationError(
            "Access validation response failed validation", correlation_id=corr_id
        ) from None


def _enforce_decision(
    decision: AccessDecision,
    config: AuthConfig,
    *,
    required_scopes: tuple[str, ...],
    required_permissions: tuple[str, ...],
    required_roles: tuple[str, ...],
) -> AccessDecision:
    if not decision.active or decision.user is None:
        raise AuthenticationError("Access token is not active")
    user = decision.user
    missing_scopes = tuple(s for s in required_scopes if s not in user.scopes)
    missing_permissions = tuple(p for p in required_permissions if p not in user.permissions)
    if not decision.allowed or missing_scopes or missing_permissions:
        raise PermissionDeniedError(
            "Insufficient scopes or permissions",
            missing_scopes=missing_scopes,
            missing_permissions=missing_permissions,
        )
    if config.access_mode == "owner_only" and not user.has_role("owner"):
        raise PermissionDeniedError(
            "Application is in owner_only mode",
            code="owner_only_denied",
        )
    if required_roles and not any(user.has_role(r) for r in required_roles):
        raise PermissionDeniedError(
            "Required role missing",
            code="role_denied",
        )
    return decision


class _SyncFlight:
    def __init__(self) -> None:
        self.event = threading.Event()
        self.decision: AccessDecision | None = None
        self.error: BaseException | None = None


class AccessValidator:
    """Synchronous fail-closed online access validator."""

    def __init__(self, config: AuthConfig, transport: SyncTransport) -> None:
        self.config = config
        self._transport = transport
        self._lock = threading.Lock()
        self._inflight: dict[tuple[Any, ...], _SyncFlight] = {}

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    def validate(
        self,
        token: str,
        *,
        token_type_hint: str | None = None,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
    ) -> AccessDecision:
        auth = _basic_auth(self.config)
        payload = _build_payload(token, token_type_hint, required_scopes, required_permissions)
        key = _single_flight_key(
            self.config, token, token_type_hint, required_scopes, required_permissions
        )
        with self._lock:
            existing = self._inflight.get(key)
            if existing is None:
                flight = _SyncFlight()
                self._inflight[key] = flight
                is_leader = True
            else:
                flight = existing
                is_leader = False

        if not is_leader:
            flight.event.wait()
            if flight.error is not None:
                raise flight.error
            assert flight.decision is not None
            return flight.decision

        try:
            response = self._transport.request(
                "POST",
                self.config.access_url,
                context="Access validation",
                json=payload,
                auth=auth,
                timeout=self.config.access_operation_timeout,
                attempt_timeout=self.config.access_timeout,
                idempotent=True,
                retries=self.config.access_retries,
                retry_delay=self.config.access_retry_delay_seconds,
                respect_retry_after=True,
            )
            decision = _parse_decision(response, issuer=self.config.issuer)
            flight.decision = decision
            return decision
        except BaseException as exc:
            flight.error = exc
            raise
        finally:
            with self._lock:
                self._inflight.pop(key, None)
            flight.event.set()

    def require(
        self,
        token: str,
        *,
        token_type_hint: str | None = None,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
        required_roles: tuple[str, ...] = (),
    ) -> AccessDecision:
        decision = self.validate(
            token,
            token_type_hint=token_type_hint,
            required_scopes=required_scopes,
            required_permissions=required_permissions,
        )
        return _enforce_decision(
            decision,
            self.config,
            required_scopes=required_scopes,
            required_permissions=required_permissions,
            required_roles=required_roles,
        )


class AsyncAccessValidator:
    """Asynchronous fail-closed online access validator."""

    def __init__(self, config: AuthConfig, transport: AsyncTransport) -> None:
        self.config = config
        self._transport = transport
        self._inflight: dict[tuple[Any, ...], asyncio.Future[AccessDecision]] = {}

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    async def validate(
        self,
        token: str,
        *,
        token_type_hint: str | None = None,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
    ) -> AccessDecision:
        auth = _basic_auth(self.config)
        payload = _build_payload(token, token_type_hint, required_scopes, required_permissions)
        key = _single_flight_key(
            self.config, token, token_type_hint, required_scopes, required_permissions
        )
        existing = self._inflight.get(key)
        if existing is not None:
            return await asyncio.shield(existing)

        loop = asyncio.get_running_loop()
        future: asyncio.Future[AccessDecision] = loop.create_future()
        self._inflight[key] = future
        try:
            response = await self._transport.request(
                "POST",
                self.config.access_url,
                context="Access validation",
                json=payload,
                auth=auth,
                timeout=self.config.access_operation_timeout,
                attempt_timeout=self.config.access_timeout,
                idempotent=True,
                retries=self.config.access_retries,
                retry_delay=self.config.access_retry_delay_seconds,
                respect_retry_after=True,
            )
            decision = _parse_decision(response, issuer=self.config.issuer)
            if not future.done():
                future.set_result(decision)
            return decision
        except BaseException as exc:
            if not future.done():
                future.set_exception(exc)
            raise
        finally:
            self._inflight.pop(key, None)

    async def require(
        self,
        token: str,
        *,
        token_type_hint: str | None = None,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
        required_roles: tuple[str, ...] = (),
    ) -> AccessDecision:
        decision = await self.validate(
            token,
            token_type_hint=token_type_hint,
            required_scopes=required_scopes,
            required_permissions=required_permissions,
        )
        return _enforce_decision(
            decision,
            self.config,
            required_scopes=required_scopes,
            required_permissions=required_permissions,
            required_roles=required_roles,
        )
