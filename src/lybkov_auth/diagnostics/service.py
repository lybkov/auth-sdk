"""Diagnostic Contract 1.0 reporting service (sync and async)."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from typing import Any
from uuid import uuid4

import httpx

from .._version import __version__
from ..config import AuthConfig, SecretValue
from ..discovery import (
    IMPLEMENTED_INTEGRATION_CONTRACT_VERSION,
    MINIMUM_INTEGRATION_CONTRACT_VERSION,
    SUPPORTED_API_VERSION,
)
from ..exceptions import (
    AuthError,
    ConfigurationError,
    DiagnosticsError,
    PermissionDeniedError,
    ResponseValidationError,
    error_from_status,
    extract_error_code,
)
from ..models.common import parse_datetime, utcnow
from ..models.diagnostics import (
    DiagnosticCapabilities,
    DiagnosticReport,
    DiagnosticResult,
    SdkInfo,
)
from ..transport import AsyncTransport, SyncTransport, extract_correlation_id

SDK_NAME = "lybkov-auth"
SDK_VERSION = __version__
MIN_REPORT_INTERVAL_SECONDS = 30.0


def _basic_auth(config: AuthConfig) -> httpx.BasicAuth:
    if config.token_endpoint_auth_method == "none" or config.client_type == "public":
        raise PermissionDeniedError(
            "Public clients cannot send confidential diagnostic reports",
            code="public_client_forbidden",
        )
    secret = config.client_secret
    if not isinstance(secret, SecretValue) or not config.client_id:
        raise ConfigurationError("Diagnostic report requires confidential client credentials")
    return httpx.BasicAuth(config.client_id, secret.get_secret_value())


def _parse_diagnostic_response(response: httpx.Response) -> DiagnosticResult:
    corr_id = extract_correlation_id(response)
    if response.status_code not in (200, 201):
        payload: Any = None
        with suppress(ValueError):
            payload = response.json()
        code = extract_error_code(payload)
        if response.status_code in (400, 409, 422):
            raise DiagnosticsError(
                f"Diagnostic report rejected ({code or response.status_code})",
                code=code or "diagnostics_error",
                status_code=response.status_code,
                correlation_id=corr_id,
            )
        raise error_from_status(response.status_code, payload, correlation_id=corr_id)
    try:
        data = response.json()
    except ValueError:
        raise ResponseValidationError(
            "Diagnostics endpoint returned non-JSON", correlation_id=corr_id
        ) from None
    if not isinstance(data, dict):
        raise ResponseValidationError(
            "Diagnostics endpoint returned invalid JSON", correlation_id=corr_id
        )
    return DiagnosticResult(
        accepted=bool(data.get("accepted", True)),
        sequence=int(data.get("sequence", 1)),
        received_at=parse_datetime(data.get("received_at")),
    )


class _DiagnosticsState:
    def __init__(
        self,
        config: AuthConfig,
        *,
        data_deletion_enabled_fn: Callable[[], bool] | None = None,
        registration_status_fn: Callable[[], dict[str, Any] | None] | None = None,
    ) -> None:
        self.config = config
        self._sequence = 0
        self._last_sent_at = 0.0
        self._data_deletion_enabled_fn = data_deletion_enabled_fn
        self._registration_status_fn = registration_status_fn

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    def next_sequence(self) -> int:
        self._sequence += 1
        return self._sequence

    def can_send_now(self) -> bool:
        if self._last_sent_at == 0.0:
            return True
        return (time.monotonic() - self._last_sent_at) >= MIN_REPORT_INTERVAL_SECONDS

    def mark_sent(self) -> None:
        self._last_sent_at = time.monotonic()

    def build_report(
        self,
        *,
        sequence: int | None = None,
        capabilities: DiagnosticCapabilities | None = None,
    ) -> DiagnosticReport:
        del_enabled = (
            self._data_deletion_enabled_fn()
            if self._data_deletion_enabled_fn is not None
            else bool(self.config.data_deletion_handler_uri)
        )
        reg_diag = (
            self._registration_status_fn() if self._registration_status_fn is not None else None
        )
        reg_rec_cap = (
            bool(reg_diag.get("contract_available"))
            if reg_diag is not None and reg_diag.get("contract_available") is not None
            else True
        )
        caps = capabilities or DiagnosticCapabilities(
            credential_recovery=True,
            credential_rotation=True,
            registration_recovery=reg_rec_cap,
            data_deletion=del_enabled,
            diagnostics_endpoint=self.config.diagnostics_enabled,
        )
        seq = sequence if sequence is not None else self.next_sequence()
        reg_ver = (
            str(reg_diag["registration_recovery_version"])
            if reg_diag is not None and reg_diag.get("registration_recovery_version") is not None
            else "1.1"
        )
        return DiagnosticReport(
            contract_version="1.0",
            report_id=str(uuid4()),
            sequence=seq,
            reported_at=utcnow(),
            application_version=self.config.application_version,
            sdk=SdkInfo(name=SDK_NAME, version=SDK_VERSION),
            auth_api_version=SUPPORTED_API_VERSION,
            integration_contract_version=IMPLEMENTED_INTEGRATION_CONTRACT_VERSION,
            registration_contract_version="1.0",
            registration_recovery_contract_version=reg_ver,
            data_deletion_contract_version="1.0" if del_enabled else None,
            capabilities=caps,
            registration_diagnostics=reg_diag,
        )

    def well_known_payload(self) -> dict[str, Any]:
        """Safe, secret-free summary for /.well-known/auth-diagnostics."""
        report = self.build_report(sequence=max(1, self._sequence))
        payload: dict[str, Any] = {
            "contract_version": report.contract_version,
            "application_version": report.application_version,
            "sdk": report.sdk.to_dict() if report.sdk else None,
            "auth_api_version": report.auth_api_version,
            "integration_contract_version": report.integration_contract_version,
            "minimum_integration_contract_version": MINIMUM_INTEGRATION_CONTRACT_VERSION,
            "registration_recovery_contract_version": report.registration_recovery_contract_version,
            "capabilities": report.capabilities.to_dict(),
        }
        if report.registration_diagnostics is not None:
            payload["registration_diagnostics"] = report.registration_diagnostics
        return payload


class DiagnosticsService:
    """Synchronous Diagnostic Contract 1.0 service."""

    def __init__(
        self,
        config: AuthConfig,
        transport: SyncTransport,
        *,
        data_deletion_enabled_fn: Callable[[], bool] | None = None,
        registration_status_fn: Callable[[], dict[str, Any] | None] | None = None,
    ) -> None:
        self._state = _DiagnosticsState(
            config,
            data_deletion_enabled_fn=data_deletion_enabled_fn,
            registration_status_fn=registration_status_fn,
        )
        self._transport = transport
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def update_config(self, config: AuthConfig) -> None:
        with self._lock:
            self._state.update_config(config)

    def build_report(
        self,
        *,
        sequence: int | None = None,
        capabilities: DiagnosticCapabilities | None = None,
    ) -> DiagnosticReport:
        with self._lock:
            return self._state.build_report(sequence=sequence, capabilities=capabilities)

    def well_known_payload(self) -> dict[str, Any]:
        with self._lock:
            return self._state.well_known_payload()

    def send_report(
        self,
        report: DiagnosticReport | None = None,
        *,
        respect_rate_limit: bool = True,
        fail_silently: bool = False,
    ) -> DiagnosticResult | None:
        with self._lock:
            if respect_rate_limit and not self._state.can_send_now():
                return None
            payload_report = report or self._state.build_report()
            url = f"{self._state.config.issuer}/api/v1/applications/diagnostics/report"
            try:
                auth = _basic_auth(self._state.config)
                resp = self._transport.request(
                    "POST",
                    url,
                    context="Diagnostic report",
                    json=payload_report.to_dict(),
                    auth=auth,
                    idempotent=True,
                )
                result = _parse_diagnostic_response(resp)
                self._state.mark_sent()
                return result
            except AuthError:
                if fail_silently:
                    return None
                raise

    def start_periodic(self) -> None:
        if not self._state.config.diagnostics_enabled or self._thread is not None:
            return
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.is_set():
                self.send_report(respect_rate_limit=True, fail_silently=True)
                self._stop_event.wait(self._state.config.diagnostics_interval)

        self._thread = threading.Thread(target=_loop, daemon=True, name="lybkov-auth-diag")
        self._thread.start()

    def close(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None


class AsyncDiagnosticsService:
    """Asynchronous Diagnostic Contract 1.0 service."""

    def __init__(
        self,
        config: AuthConfig,
        transport: AsyncTransport,
        *,
        data_deletion_enabled_fn: Callable[[], bool] | None = None,
        registration_status_fn: Callable[[], dict[str, Any] | None] | None = None,
    ) -> None:
        self._state = _DiagnosticsState(
            config,
            data_deletion_enabled_fn=data_deletion_enabled_fn,
            registration_status_fn=registration_status_fn,
        )
        self._transport = transport
        self._task: asyncio.Task[None] | None = None

    def update_config(self, config: AuthConfig) -> None:
        self._state.update_config(config)

    def build_report(
        self,
        *,
        sequence: int | None = None,
        capabilities: DiagnosticCapabilities | None = None,
    ) -> DiagnosticReport:
        return self._state.build_report(sequence=sequence, capabilities=capabilities)

    def well_known_payload(self) -> dict[str, Any]:
        return self._state.well_known_payload()

    async def send_report(
        self,
        report: DiagnosticReport | None = None,
        *,
        respect_rate_limit: bool = True,
        fail_silently: bool = False,
    ) -> DiagnosticResult | None:
        if respect_rate_limit and not self._state.can_send_now():
            return None
        payload_report = report or self._state.build_report()
        url = f"{self._state.config.issuer}/api/v1/applications/diagnostics/report"
        try:
            auth = _basic_auth(self._state.config)
            resp = await self._transport.request(
                "POST",
                url,
                context="Diagnostic report",
                json=payload_report.to_dict(),
                auth=auth,
                idempotent=True,
            )
            result = _parse_diagnostic_response(resp)
            self._state.mark_sent()
            return result
        except AuthError:
            if fail_silently:
                return None
            raise

    def start_periodic(self) -> None:
        if not self._state.config.diagnostics_enabled or self._task is not None:
            return

        async def _loop() -> None:
            while True:
                await self.send_report(respect_rate_limit=True, fail_silently=True)
                await asyncio.sleep(self._state.config.diagnostics_interval)

        self._task = asyncio.create_task(_loop(), name="lybkov-auth-diag")

    async def aclose(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with suppress(asyncio.CancelledError):
                await self._task
            self._task = None
