"""Data Deletion Contract 1.0 integration (signed request verification, replay, idempotency)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Mapping
from contextlib import suppress
from datetime import timedelta
from typing import Any

import httpx

from ..config import AuthConfig, SecretValue
from ..discovery import AsyncDiscoveryService, DiscoveryService
from ..exceptions import (
    AuthUnavailableError,
    ConfigurationError,
    DataDeletionError,
    PermissionDeniedError,
    ReplayDetectedError,
    ResponseValidationError,
    TokenValidationError,
    error_from_status,
    extract_error_code,
)
from ..models.common import parse_datetime, parse_timestamp, utcnow
from ..models.deletion import (
    DeletionReadiness,
    DeletionRequest,
    DeletionResult,
    DeletionStatusReport,
)
from ..storage.interfaces import AsyncDataDeletionStore, DataDeletionStore
from ..transport import AsyncTransport, SyncTransport, extract_correlation_id

DeletionHandler = Callable[[DeletionRequest], DeletionResult | Awaitable[DeletionResult]]
ReadinessChecker = Callable[[], bool | Awaitable[bool]]


def _basic_auth(config: AuthConfig) -> httpx.BasicAuth:
    if config.token_endpoint_auth_method == "none" or config.client_type == "public":
        raise PermissionDeniedError(
            "Public clients cannot call data deletion endpoints",
            code="public_client_forbidden",
        )
    secret = config.client_secret
    if not isinstance(secret, SecretValue) or not config.client_id:
        raise ConfigurationError("Data deletion API requires confidential client credentials")
    return httpx.BasicAuth(config.client_id, secret.get_secret_value())


def _extract_jwt(payload: str | Mapping[str, Any]) -> str:
    if isinstance(payload, str):
        if not payload:
            raise DataDeletionError("Empty deletion request token")
        return payload
    token = payload.get("request")
    if not isinstance(token, str) or not token:
        raise DataDeletionError("Deletion payload missing 'request' JWT")
    return token


def _validate_deletion_claims(
    header: Mapping[str, Any],
    claims: Mapping[str, Any],
    config: AuthConfig,
) -> tuple[str, DeletionRequest | None]:
    if header.get("typ") != "data-deletion+jwt":
        raise DataDeletionError("Invalid deletion token typ (expected data-deletion+jwt)")
    if claims.get("iss") != config.issuer:
        raise DataDeletionError("Deletion token issuer mismatch")
    aud = claims.get("aud")
    if aud != config.effective_client_id:
        raise DataDeletionError("Deletion token audience mismatch")
    if claims.get("contract_version") != "1.0":
        raise DataDeletionError("Unsupported deletion contract_version")

    now = utcnow()
    now_ts = int(now.timestamp())
    iat = claims.get("iat")
    exp = claims.get("exp")
    if not isinstance(iat, int) or isinstance(iat, bool):
        raise DataDeletionError("Deletion token missing valid iat")
    if not isinstance(exp, int) or isinstance(exp, bool):
        raise DataDeletionError("Deletion token missing valid exp")
    if exp <= now_ts - config.clock_skew_seconds:
        raise DataDeletionError("Deletion token expired")
    if iat > now_ts + config.clock_skew_seconds:
        raise DataDeletionError("Deletion token issued in the future")
    if exp - iat > 120:
        raise DataDeletionError("Deletion token lifetime exceeds 120s")

    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti:
        raise DataDeletionError("Deletion token missing jti")

    event = claims.get("event")
    if event == "user.data_deletion_probe":
        return "probe", None
    if event != "user.data_deletion_requested":
        raise DataDeletionError(f"Unsupported deletion event: {event!r}")

    req_id = claims.get("request_id")
    user_id = claims.get("user_id")
    app_id = claims.get("application_id")
    idem_key = claims.get("idempotency_key")
    generation = claims.get("generation")
    requested_at = parse_datetime(claims.get("requested_at"))
    if (
        not isinstance(req_id, str)
        or not isinstance(user_id, str)
        or not isinstance(app_id, str)
        or not isinstance(idem_key, str)
        or not isinstance(generation, int)
        or requested_at is None
    ):
        raise DataDeletionError("Deletion request token missing required claims")

    req = DeletionRequest(
        request_id=req_id,
        user_id=user_id,
        application_id=app_id,
        idempotency_key=idem_key,
        generation=generation,
        requested_at=requested_at,
        jti=jti,
        issuer=str(claims["iss"]),
        audience=str(aud),
        raw_claims=dict(claims),
    )
    return "request", req


def _parse_json(response: httpx.Response, *, context: str) -> dict[str, Any]:
    corr_id = extract_correlation_id(response)
    if response.status_code not in (200, 201):
        payload: Any = None
        with suppress(ValueError):
            payload = response.json()
        code = extract_error_code(payload)
        if response.status_code in (400, 404, 409, 422):
            raise DataDeletionError(
                f"{context} failed ({code or response.status_code})",
                code=code or "data_deletion_error",
                status_code=response.status_code,
                correlation_id=corr_id,
            )
        raise error_from_status(response.status_code, payload, correlation_id=corr_id)
    try:
        data = response.json()
    except ValueError:
        raise ResponseValidationError(
            f"{context} returned non-JSON", correlation_id=corr_id
        ) from None
    if not isinstance(data, dict):
        raise ResponseValidationError(f"{context} returned invalid JSON", correlation_id=corr_id)
    return data


def _build_status_report(
    req: DeletionRequest,
    result: DeletionResult,
    *,
    sequence: int,
) -> DeletionStatusReport:
    if (
        result.personal_data_deleted
        and result.sessions_revoked
        and result.backup_restore_protected
        and not result.retained
    ):
        status = "completed"
    elif not result.personal_data_deleted and result.retained:
        status = "partially_completed"
    else:
        return DeletionStatusReport(
            request_id=req.request_id,
            idempotency_key=req.idempotency_key,
            sequence=sequence,
            status="failed",
            error="deletion_failed"
            if not result.personal_data_deleted
            else "restore_protection_failed",
        )
    return DeletionStatusReport(
        request_id=req.request_id,
        idempotency_key=req.idempotency_key,
        sequence=sequence,
        status=status,  # type: ignore[arg-type]
        result=result,
    )


class DataDeletionService:
    """Synchronous Data Deletion Contract 1.0 service."""

    def __init__(
        self,
        config: AuthConfig,
        transport: SyncTransport,
        discovery: DiscoveryService,
        store: DataDeletionStore,
    ) -> None:
        self.config = config
        self._transport = transport
        self._discovery = discovery
        self._store = store
        self._handler: DeletionHandler | None = None
        self._readiness_checker: ReadinessChecker | None = None

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    @property
    def has_handler(self) -> bool:
        return self._handler is not None

    def register_handler(
        self,
        handler: DeletionHandler,
        *,
        readiness_checker: ReadinessChecker | None = None,
    ) -> None:
        self._handler = handler
        self._readiness_checker = readiness_checker

    def register_capability(
        self,
        *,
        handler_uri: str | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        target_uri = handler_uri or self.config.data_deletion_handler_uri
        if not target_uri:
            raise ConfigurationError("data_deletion_handler_uri is required")
        auth = _basic_auth(self.config)
        url = f"{self.config.issuer}/api/v1/applications/data-deletion/capability"
        resp = self._transport.request(
            "PUT",
            url,
            context="Data deletion capability",
            json={
                "enabled": enabled,
                "contract_version": "1.0",
                "handler_uri": target_uri,
            },
            auth=auth,
            idempotent=True,
        )
        return _parse_json(resp, context="Data deletion capability")

    def report_status(
        self,
        report: DeletionStatusReport,
        *,
        max_retries: int = 3,
    ) -> dict[str, Any]:
        auth = _basic_auth(self.config)
        url = (
            f"{self.config.issuer}/api/v1/applications/data-deletion"
            f"/requests/{report.request_id}/status"
        )
        last_exc: Exception | None = None
        for attempt in range(max(1, max_retries)):
            try:
                resp = self._transport.request(
                    "POST",
                    url,
                    context="Data deletion status",
                    json=report.to_dict(),
                    auth=auth,
                    idempotent=True,
                )
                return _parse_json(resp, context="Data deletion status")
            except AuthUnavailableError as exc:
                last_exc = exc
                if attempt + 1 < max_retries:
                    time.sleep(0.1 * (attempt + 1))
                    continue
                raise
        raise AuthUnavailableError("Data deletion status reporting failed") from last_exc

    def handle_request(
        self,
        payload: str | Mapping[str, Any],
        *,
        report_to_auth: bool = True,
    ) -> dict[str, Any]:
        token = _extract_jwt(payload)
        try:
            header, claims = self._discovery.verify_jwt(token)
        except TokenValidationError as exc:
            raise DataDeletionError(str(exc), code=exc.code) from None

        kind, req = _validate_deletion_claims(header, claims, self.config)
        if kind == "probe":
            ready = self._handler is not None
            if ready and self._readiness_checker is not None:
                res = self._readiness_checker()
                ready = bool(res)
            return DeletionReadiness(ready=ready).to_dict()

        assert req is not None
        existing = self._store.get_receipt(req.request_id)
        if existing is not None:
            return existing

        exp_dt = parse_timestamp(claims.get("exp")) or (utcnow() + timedelta(seconds=120))
        if not self._store.consume_jti(req.jti, exp_dt):
            raise ReplayDetectedError("Deletion request jti already used")

        if self._handler is None:
            raise DataDeletionError("No data deletion handler registered", code="handler_missing")

        result = self._handler(req)
        if not isinstance(result, DeletionResult):
            raise DataDeletionError("Sync deletion handler must return DeletionResult")

        status_report = _build_status_report(req, result, sequence=1)
        receipt: dict[str, Any] = {
            "request_id": req.request_id,
            "status": "accepted",
            "accepted_at": utcnow().isoformat(),
            "outcome": status_report.status,
        }
        self._store.save_receipt(req.request_id, receipt)
        if report_to_auth:
            self.report_status(status_report)
        return receipt


class AsyncDataDeletionService:
    """Asynchronous Data Deletion Contract 1.0 service."""

    def __init__(
        self,
        config: AuthConfig,
        transport: AsyncTransport,
        discovery: AsyncDiscoveryService,
        store: AsyncDataDeletionStore,
    ) -> None:
        self.config = config
        self._transport = transport
        self._discovery = discovery
        self._store = store
        self._handler: DeletionHandler | None = None
        self._readiness_checker: ReadinessChecker | None = None

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    @property
    def has_handler(self) -> bool:
        return self._handler is not None

    def register_handler(
        self,
        handler: DeletionHandler,
        *,
        readiness_checker: ReadinessChecker | None = None,
    ) -> None:
        self._handler = handler
        self._readiness_checker = readiness_checker

    async def register_capability(
        self,
        *,
        handler_uri: str | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        target_uri = handler_uri or self.config.data_deletion_handler_uri
        if not target_uri:
            raise ConfigurationError("data_deletion_handler_uri is required")
        auth = _basic_auth(self.config)
        url = f"{self.config.issuer}/api/v1/applications/data-deletion/capability"
        resp = await self._transport.request(
            "PUT",
            url,
            context="Data deletion capability",
            json={
                "enabled": enabled,
                "contract_version": "1.0",
                "handler_uri": target_uri,
            },
            auth=auth,
            idempotent=True,
        )
        return _parse_json(resp, context="Data deletion capability")

    async def report_status(
        self,
        report: DeletionStatusReport,
        *,
        max_retries: int = 3,
    ) -> dict[str, Any]:
        auth = _basic_auth(self.config)
        url = (
            f"{self.config.issuer}/api/v1/applications/data-deletion"
            f"/requests/{report.request_id}/status"
        )
        last_exc: Exception | None = None
        for attempt in range(max(1, max_retries)):
            try:
                resp = await self._transport.request(
                    "POST",
                    url,
                    context="Data deletion status",
                    json=report.to_dict(),
                    auth=auth,
                    idempotent=True,
                )
                return _parse_json(resp, context="Data deletion status")
            except AuthUnavailableError as exc:
                last_exc = exc
                if attempt + 1 < max_retries:
                    await asyncio.sleep(0.1 * (attempt + 1))
                    continue
                raise
        raise AuthUnavailableError("Data deletion status reporting failed") from last_exc

    async def handle_request(
        self,
        payload: str | Mapping[str, Any],
        *,
        report_to_auth: bool = True,
    ) -> dict[str, Any]:
        token = _extract_jwt(payload)
        try:
            header, claims = await self._discovery.verify_jwt(token)
        except TokenValidationError as exc:
            raise DataDeletionError(str(exc), code=exc.code) from None

        kind, req = _validate_deletion_claims(header, claims, self.config)
        if kind == "probe":
            ready = self._handler is not None
            if ready and self._readiness_checker is not None:
                res = self._readiness_checker()
                if isinstance(res, Awaitable):
                    ready = bool(await res)
                else:
                    ready = bool(res)
            return DeletionReadiness(ready=ready).to_dict()

        assert req is not None
        existing = await self._store.get_receipt(req.request_id)
        if existing is not None:
            return existing

        exp_dt = parse_timestamp(claims.get("exp")) or (utcnow() + timedelta(seconds=120))
        if not await self._store.consume_jti(req.jti, exp_dt):
            raise ReplayDetectedError("Deletion request jti already used")

        if self._handler is None:
            raise DataDeletionError("No data deletion handler registered", code="handler_missing")

        raw_result = self._handler(req)
        result = await raw_result if isinstance(raw_result, Awaitable) else raw_result
        if not isinstance(result, DeletionResult):
            raise DataDeletionError("Deletion handler must return DeletionResult")

        status_report = _build_status_report(req, result, sequence=1)
        receipt: dict[str, Any] = {
            "request_id": req.request_id,
            "status": "accepted",
            "accepted_at": utcnow().isoformat(),
            "outcome": status_report.status,
        }
        await self._store.save_receipt(req.request_id, receipt)
        if report_to_auth:
            await self.report_status(status_report)
        return receipt
