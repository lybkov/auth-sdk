"""OIDC Discovery, JWKS caching/rotation, and contract compatibility checking."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Mapping
from contextlib import suppress
from typing import Any

import httpx

from .config import AuthConfig
from .exceptions import (
    CompatibilityError,
    ResponseValidationError,
    TokenValidationError,
    error_from_status,
)
from .models.registration import CompatibilityReport
from .tokens.jwt import decode_jwt_header, extract_jwks_keys, verify_jwt_with_jwks
from .transport import AsyncTransport, SyncTransport, extract_correlation_id, validate_outbound_url
from .transport.ssrf import require_issuer_origin

SUPPORTED_API_VERSION = "v1"
SUPPORTED_INTEGRATION_CONTRACT_MAJOR = 1
SUPPORTED_INTEGRATION_CONTRACT_MINOR = 4
MINIMUM_INTEGRATION_CONTRACT_VERSION = (
    f"{SUPPORTED_INTEGRATION_CONTRACT_MAJOR}.{SUPPORTED_INTEGRATION_CONTRACT_MINOR}"
)
IMPLEMENTED_INTEGRATION_CONTRACT_VERSION = "1.6"


def validate_discovery(payload: Mapping[str, Any], config: AuthConfig) -> dict[str, Any]:
    """Validate OIDC Discovery document against Auth Integration Contract 1.4 and SSRF rules."""
    if payload.get("issuer") != config.issuer:
        raise ResponseValidationError("Discovery issuer mismatch")
    for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        value = payload.get(name)
        if not isinstance(value, str) or not value:
            raise ResponseValidationError(f"Discovery missing {name}")
        if name != "jwks_uri":
            require_issuer_origin(value, config.issuer)
        validate_outbound_url(
            value,
            issuer=config.issuer,
            allow_private_network=config.allow_private_network,
            context=f"Discovery {name}",
        )
    for opt in (
        "userinfo_endpoint",
        "revocation_endpoint",
        "introspection_endpoint",
        "end_session_endpoint",
    ):
        value = payload.get(opt)
        if value is not None:
            if not isinstance(value, str) or not value:
                raise ResponseValidationError(f"Discovery invalid {opt}")
            require_issuer_origin(value, config.issuer)
            validate_outbound_url(
                value,
                issuer=config.issuer,
                allow_private_network=config.allow_private_network,
                context=f"Discovery {opt}",
            )
    response_types = payload.get("response_types_supported")
    if isinstance(response_types, list) and "code" not in response_types:
        raise ResponseValidationError("Authorization code flow unsupported by issuer")
    methods = payload.get("code_challenge_methods_supported")
    if isinstance(methods, list) and "S256" not in methods:
        raise ResponseValidationError("PKCE S256 unsupported by issuer")
    auth_methods = payload.get("token_endpoint_auth_methods_supported")
    if isinstance(auth_methods, list) and not auth_methods:
        raise ResponseValidationError("Issuer reports no token_endpoint_auth_methods_supported")
    return {str(k): v for k, v in payload.items()}


def _parse_json_response(response: httpx.Response, *, context: str) -> dict[str, Any]:
    corr_id = extract_correlation_id(response)
    if response.status_code != 200:
        payload: Any = None
        with suppress(ValueError):
            payload = response.json()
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


def check_contract_compatibility(
    discovery: Mapping[str, Any],
    issuer: str,
) -> CompatibilityReport:
    """Evaluate server contract compatibility from Discovery metadata.

    Distinguishes:
    - ``full``: matching API v1 and Integration Contract >= 1.3 with optional features
    - ``partial``: compatible major contract (1.x) with older minor version
    - ``missing_optional``: core OAuth/OIDC works, optional diagnostics/deletion absent
    - ``incompatible``: unsupported major contract version or missing core OAuth capabilities
    - ``unknown``: server did not advertise explicit contract version fields
    """
    warnings: list[str] = []
    api_ver = discovery.get("auth_api_version")
    ic_ver = discovery.get("auth_integration_contract_version")
    diag_ver = discovery.get("auth_diagnostic_contract_version")
    del_ver = discovery.get("auth_data_deletion_contract_version")

    api_str = str(api_ver) if isinstance(api_ver, str) else None
    ic_str = str(ic_ver) if isinstance(ic_ver, str) else None
    diag_supported = isinstance(diag_ver, str) or bool(discovery.get("diagnostics_endpoint"))
    del_supported = isinstance(del_ver, str) or bool(discovery.get("data_deletion_supported"))
    reg_rec_ver = discovery.get("auth_registration_recovery_version")
    reg_rec_str = str(reg_rec_ver) if isinstance(reg_rec_ver, str) else None
    reg_rec_supported = bool(discovery.get("auth_registration_recovery_supported")) or (
        reg_rec_str is not None
    )

    if api_str is not None and api_str not in {"v1", "v2"}:
        return CompatibilityReport(
            status="incompatible",
            issuer=issuer,
            auth_api_version=api_str,
            integration_contract_version=ic_str,
            diagnostics_supported=diag_supported,
            data_deletion_supported=del_supported,
            registration_recovery_supported=reg_rec_supported,
            registration_recovery_version=reg_rec_str,
            reason=f"Unsupported auth_api_version: {api_str}",
        )

    if ic_str is not None:
        parts = ic_str.split(".")
        try:
            major = int(parts[0])
            minor = int(parts[1]) if len(parts) > 1 else 0
        except ValueError:
            return CompatibilityReport(
                status="incompatible",
                issuer=issuer,
                auth_api_version=api_str,
                integration_contract_version=ic_str,
                reason=f"Malformed integration_contract_version: {ic_str}",
            )
        if major != SUPPORTED_INTEGRATION_CONTRACT_MAJOR:
            return CompatibilityReport(
                status="incompatible",
                issuer=issuer,
                auth_api_version=api_str,
                integration_contract_version=ic_str,
                reason=f"Incompatible integration contract major version: {ic_str}",
            )
        if minor < SUPPORTED_INTEGRATION_CONTRACT_MINOR:
            warnings.append(f"Older integration contract {ic_str} (< 1.4)")
            return CompatibilityReport(
                status="partial",
                issuer=issuer,
                auth_api_version=api_str,
                integration_contract_version=ic_str,
                diagnostics_supported=diag_supported,
                data_deletion_supported=del_supported,
                registration_recovery_supported=reg_rec_supported,
                registration_recovery_version=reg_rec_str,
                warnings=tuple(warnings),
            )
        if not diag_supported:
            warnings.append("Diagnostics contract not advertised by issuer")
            return CompatibilityReport(
                status="missing_optional",
                issuer=issuer,
                auth_api_version=api_str,
                integration_contract_version=ic_str,
                diagnostics_supported=False,
                data_deletion_supported=del_supported,
                registration_recovery_supported=reg_rec_supported,
                registration_recovery_version=reg_rec_str,
                warnings=tuple(warnings),
            )
        return CompatibilityReport(
            status="full",
            issuer=issuer,
            auth_api_version=api_str or SUPPORTED_API_VERSION,
            integration_contract_version=ic_str,
            diagnostics_supported=diag_supported,
            data_deletion_supported=del_supported,
            registration_recovery_supported=reg_rec_supported,
            registration_recovery_version=reg_rec_str,
        )

    warnings.append("Issuer did not advertise auth_integration_contract_version")
    return CompatibilityReport(
        status="unknown",
        issuer=issuer,
        auth_api_version=api_str,
        integration_contract_version=None,
        diagnostics_supported=diag_supported,
        data_deletion_supported=del_supported,
        registration_recovery_supported=reg_rec_supported,
        registration_recovery_version=reg_rec_str,
        warnings=tuple(warnings),
    )


class _DiscoveryState:
    def __init__(self, config: AuthConfig) -> None:
        self.config = config
        self.discovery_cache: dict[str, Any] | None = None
        self.discovery_at = 0.0
        self.jwks_cache: dict[str, dict[str, Any]] | None = None
        self.jwks_at = 0.0
        self.jwks_generation = 0

    def update_config(self, config: AuthConfig) -> None:
        if config.issuer != self.config.issuer:
            self.discovery_cache = None
            self.discovery_at = 0.0
            self.jwks_cache = None
            self.jwks_at = 0.0
        self.config = config

    def discovery_fresh(self) -> bool:
        return (
            self.discovery_cache is not None
            and time.monotonic() - self.discovery_at < self.config.discovery_ttl_seconds
        )

    def jwks_fresh(self) -> bool:
        return (
            self.jwks_cache is not None
            and time.monotonic() - self.jwks_at < self.config.jwks_ttl_seconds
        )

    def store_discovery(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        validated = validate_discovery(payload, self.config)
        self.discovery_cache = validated
        self.discovery_at = time.monotonic()
        return dict(validated)

    def store_jwks(self, payload: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
        keys = extract_jwks_keys(payload)
        self.jwks_cache = keys
        self.jwks_at = time.monotonic()
        self.jwks_generation += 1
        return dict(keys)


class DiscoveryService:
    """Synchronous OIDC Discovery, JWKS cache with key-rotation refresh, and compatibility."""

    def __init__(self, config: AuthConfig, transport: SyncTransport) -> None:
        self._state = _DiscoveryState(config)
        self._transport = transport
        self._lock = threading.RLock()

    def update_config(self, config: AuthConfig) -> None:
        with self._lock:
            self._state.update_config(config)

    def get_discovery(self, *, force_refresh: bool = False) -> dict[str, Any]:
        with self._lock:
            if not force_refresh and self._state.discovery_fresh():
                assert self._state.discovery_cache is not None
                return dict(self._state.discovery_cache)
            response = self._transport.request(
                "GET",
                self._state.config.discovery_url,
                context="OIDC Discovery",
                idempotent=True,
            )
            data = _parse_json_response(response, context="OIDC Discovery")
            return self._state.store_discovery(data)

    def get_jwks(self, *, force_refresh: bool = False) -> dict[str, dict[str, Any]]:
        with self._lock:
            if not force_refresh and self._state.jwks_fresh():
                assert self._state.jwks_cache is not None
                return dict(self._state.jwks_cache)
            discovery = self.get_discovery(force_refresh=force_refresh)
            response = self._transport.request(
                "GET",
                str(discovery["jwks_uri"]),
                context="JWKS",
                idempotent=True,
            )
            data = _parse_json_response(response, context="JWKS")
            return self._state.store_jwks(data)

    def verify_jwt(self, token: str) -> tuple[dict[str, Any], dict[str, Any]]:
        header = decode_jwt_header(token)
        kid = header.get("kid")
        keys = self.get_jwks()
        if not isinstance(kid, str) or kid not in keys:
            # Key rotation: refresh JWKS once on unknown kid
            keys = self.get_jwks(force_refresh=True)
        try:
            return verify_jwt_with_jwks(
                token,
                keys,
                allowed_algorithms=self._state.config._allowed_algorithms,
            )
        except TokenValidationError:
            # Also try forced JWKS refresh if signature failed against cached keys
            refreshed = self.get_jwks(force_refresh=True)
            if refreshed != keys:
                return verify_jwt_with_jwks(
                    token,
                    refreshed,
                    allowed_algorithms=self._state.config._allowed_algorithms,
                )
            raise

    def check_compatibility(
        self, *, force_refresh: bool = False, raise_on_incompatible: bool = True
    ) -> CompatibilityReport:
        discovery = self.get_discovery(force_refresh=force_refresh)
        report = check_contract_compatibility(discovery, self._state.config.issuer)
        if raise_on_incompatible and report.status == "incompatible":
            raise CompatibilityError(report.reason or "Incompatible Auth contract")
        return report


class AsyncDiscoveryService:
    """Asynchronous OIDC Discovery, JWKS cache with key-rotation refresh, and compatibility."""

    def __init__(self, config: AuthConfig, transport: AsyncTransport) -> None:
        self._state = _DiscoveryState(config)
        self._transport = transport
        self._lock: asyncio.Lock | None = None

    def _guard(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    def update_config(self, config: AuthConfig) -> None:
        self._state.update_config(config)

    async def get_discovery(self, *, force_refresh: bool = False) -> dict[str, Any]:
        async with self._guard():
            if not force_refresh and self._state.discovery_fresh():
                assert self._state.discovery_cache is not None
                return dict(self._state.discovery_cache)
            response = await self._transport.request(
                "GET",
                self._state.config.discovery_url,
                context="OIDC Discovery",
                idempotent=True,
            )
            data = _parse_json_response(response, context="OIDC Discovery")
            return self._state.store_discovery(data)

    async def get_jwks(self, *, force_refresh: bool = False) -> dict[str, dict[str, Any]]:
        async with self._guard():
            if not force_refresh and self._state.jwks_fresh():
                assert self._state.jwks_cache is not None
                return dict(self._state.jwks_cache)
            # Fetch discovery outside recursive lock acquisition
            if force_refresh or not self._state.discovery_fresh():
                disc_resp = await self._transport.request(
                    "GET",
                    self._state.config.discovery_url,
                    context="OIDC Discovery",
                    idempotent=True,
                )
                discovery = self._state.store_discovery(
                    _parse_json_response(disc_resp, context="OIDC Discovery")
                )
            else:
                assert self._state.discovery_cache is not None
                discovery = dict(self._state.discovery_cache)
            response = await self._transport.request(
                "GET",
                str(discovery["jwks_uri"]),
                context="JWKS",
                idempotent=True,
            )
            data = _parse_json_response(response, context="JWKS")
            return self._state.store_jwks(data)

    async def verify_jwt(self, token: str) -> tuple[dict[str, Any], dict[str, Any]]:
        header = decode_jwt_header(token)
        kid = header.get("kid")
        keys = await self.get_jwks()
        if not isinstance(kid, str) or kid not in keys:
            keys = await self.get_jwks(force_refresh=True)
        try:
            return verify_jwt_with_jwks(
                token,
                keys,
                allowed_algorithms=self._state.config._allowed_algorithms,
            )
        except TokenValidationError:
            refreshed = await self.get_jwks(force_refresh=True)
            if refreshed != keys:
                return verify_jwt_with_jwks(
                    token,
                    refreshed,
                    allowed_algorithms=self._state.config._allowed_algorithms,
                )
            raise

    async def check_compatibility(
        self, *, force_refresh: bool = False, raise_on_incompatible: bool = True
    ) -> CompatibilityReport:
        discovery = await self.get_discovery(force_refresh=force_refresh)
        report = check_contract_compatibility(discovery, self._state.config.issuer)
        if raise_on_incompatible and report.status == "incompatible":
            raise CompatibilityError(report.reason or "Incompatible Auth contract")
        return report
