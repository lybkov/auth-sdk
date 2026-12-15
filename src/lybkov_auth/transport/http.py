"""Sync and async HTTP transport wrappers with size limits, SSRF checks, and safe retries."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Mapping
from contextlib import suppress
from typing import Any

import httpx

from ..config import AuthConfig
from ..exceptions import AuthUnavailableError, ResponseValidationError
from .ssrf import validate_outbound_url

_RETRYABLE_STATUSES = frozenset({502, 503, 504})


def extract_correlation_id(response: httpx.Response) -> str | None:
    value = response.headers.get("X-Request-ID") or response.headers.get("X-Correlation-ID")
    return str(value) if value is not None else None


def check_response_size(response: httpx.Response, max_bytes: int, context: str) -> None:
    content_length = response.headers.get("Content-Length")
    if content_length is not None:
        with suppress(ValueError):
            if int(content_length) > max_bytes:
                raise ResponseValidationError(f"{context} response exceeds max size")
    if len(response.content) > max_bytes:
        raise ResponseValidationError(f"{context} response exceeds max size")


class SyncTransport:
    """Synchronous HTTP transport with SSRF validation and bounded response sizes."""

    def __init__(
        self,
        config: AuthConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float | None = None,
    ) -> None:
        self.config = config
        self._custom_transport = transport is not None
        self._client = httpx.Client(
            timeout=timeout if timeout is not None else config.timeout,
            verify=config.verify_tls,
            proxy=config.proxy,
            follow_redirects=False,
            headers={"User-Agent": config.user_agent, "Accept": "application/json"},
            transport=transport,
        )

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    def close(self) -> None:
        self._client.close()

    def request(
        self,
        method: str,
        url: str,
        *,
        context: str = "Auth",
        max_bytes: int | None = None,
        idempotent: bool = False,
        retries: int = 1,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        data: Mapping[str, Any] | None = None,
        json: Any = None,
        auth: httpx.Auth | tuple[str, str] | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        validate_outbound_url(
            url,
            issuer=self.config.issuer,
            allow_private_network=self.config.allow_private_network,
            resolve_dns=not self._custom_transport,
            context=context,
        )
        limit = max_bytes if max_bytes is not None else self.config.max_response_bytes
        attempts = (1 + max(0, retries)) if idempotent else 1
        last_exc: Exception | None = None

        for attempt in range(attempts):
            try:
                response = self._client.request(
                    method,
                    url,
                    headers=headers,
                    params=params,
                    data=data,
                    json=json,
                    auth=auth,
                    timeout=timeout,
                )
            except httpx.TimeoutException as exc:
                last_exc = exc
                if attempt + 1 < attempts:
                    time.sleep(0.05 * (attempt + 1))
                    continue
                raise AuthUnavailableError(f"{context} request timed out") from None
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt + 1 < attempts:
                    time.sleep(0.05 * (attempt + 1))
                    continue
                raise AuthUnavailableError(f"{context} transport failed") from None

            if response.status_code in _RETRYABLE_STATUSES and attempt + 1 < attempts:
                time.sleep(0.05 * (attempt + 1))
                continue

            check_response_size(response, limit, context)
            return response

        raise AuthUnavailableError(f"{context} request failed") from last_exc


class AsyncTransport:
    """Asynchronous HTTP transport with SSRF validation and bounded response sizes."""

    def __init__(
        self,
        config: AuthConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float | None = None,
    ) -> None:
        self.config = config
        self._custom_transport = transport is not None
        self._client = httpx.AsyncClient(
            timeout=timeout if timeout is not None else config.timeout,
            verify=config.verify_tls,
            proxy=config.proxy,
            follow_redirects=False,
            headers={"User-Agent": config.user_agent, "Accept": "application/json"},
            transport=transport,
        )

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    async def aclose(self) -> None:
        await self._client.aclose()

    async def request(
        self,
        method: str,
        url: str,
        *,
        context: str = "Auth",
        max_bytes: int | None = None,
        idempotent: bool = False,
        retries: int = 1,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        data: Mapping[str, Any] | None = None,
        json: Any = None,
        auth: httpx.Auth | tuple[str, str] | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        validate_outbound_url(
            url,
            issuer=self.config.issuer,
            allow_private_network=self.config.allow_private_network,
            resolve_dns=not self._custom_transport,
            context=context,
        )
        limit = max_bytes if max_bytes is not None else self.config.max_response_bytes
        attempts = (1 + max(0, retries)) if idempotent else 1
        last_exc: Exception | None = None

        for attempt in range(attempts):
            try:
                response = await self._client.request(
                    method,
                    url,
                    headers=headers,
                    params=params,
                    data=data,
                    json=json,
                    auth=auth,
                    timeout=timeout,
                )
            except httpx.TimeoutException as exc:
                last_exc = exc
                if attempt + 1 < attempts:
                    await asyncio.sleep(0.05 * (attempt + 1))
                    continue
                raise AuthUnavailableError(f"{context} request timed out") from None
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt + 1 < attempts:
                    await asyncio.sleep(0.05 * (attempt + 1))
                    continue
                raise AuthUnavailableError(f"{context} transport failed") from None

            if response.status_code in _RETRYABLE_STATUSES and attempt + 1 < attempts:
                await asyncio.sleep(0.05 * (attempt + 1))
                continue

            check_response_size(response, limit, context)
            return response

        raise AuthUnavailableError(f"{context} request failed") from last_exc
