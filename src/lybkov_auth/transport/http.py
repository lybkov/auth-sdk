"""Sync and async HTTP transports with pinned SSRF protection, streaming limits, and deadlines."""

from __future__ import annotations

import asyncio
import random
import socket
import ssl
import time
from collections.abc import Mapping
from contextlib import suppress
from typing import Any

import httpx

from ..config import AuthConfig
from ..exceptions import AuthUnavailableError, ConfigurationError, ResponseValidationError
from .pinned import PinnedAsyncTransport, PinnedSyncTransport
from .ssrf import (
    require_issuer_origin,
    reset_request_deadline,
    set_request_deadline,
    validate_outbound_url,
    validate_proxy_url,
)

_RETRYABLE_STATUSES = frozenset({502, 503, 504})


def _jittered_delay(base_delay: float, attempt: int, remaining: float) -> float:
    raw = base_delay * (attempt + 1)
    if raw <= 0 or remaining <= 0:
        return 0.0
    jittered = raw * random.uniform(0.75, 1.25)  # noqa: S311
    return min(jittered, remaining)


def _parse_retry_after(response: httpx.Response) -> float | None:
    raw = response.headers.get("Retry-After")
    if not raw:
        return None
    with suppress(ValueError):
        value = float(raw.strip())
        if value >= 0:
            return value
    return None


def _classify_transport_error(exc: BaseException) -> tuple[str, str]:
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, httpx.ProxyError):
            return ("proxy_error", "proxy connection failed")
        if isinstance(cur, ssl.SSLError):
            return ("tls_error", "TLS handshake failed")
        if isinstance(cur, socket.gaierror):
            return ("dns_error", "DNS resolution failed")
        cur = cur.__cause__ or cur.__context__
    return ("network_error", "transport failed")


def extract_correlation_id(response: httpx.Response) -> str | None:
    value = response.headers.get("X-Request-ID") or response.headers.get("X-Correlation-ID")
    return str(value) if value is not None else None


def _check_content_length(response: httpx.Response, max_bytes: int, context: str) -> None:
    content_length = response.headers.get("Content-Length")
    if content_length is not None:
        with suppress(ValueError):
            if int(content_length) > max_bytes:
                raise ResponseValidationError(f"{context} response exceeds max size")


def check_response_size(response: httpx.Response, max_bytes: int, context: str) -> None:
    _check_content_length(response, max_bytes, context)
    if len(response.content) > max_bytes:
        raise ResponseValidationError(f"{context} response exceeds max size")


def _build_timeout(config: AuthConfig, overall_timeout: float) -> httpx.Timeout:
    return httpx.Timeout(
        connect=min(config.connect_timeout, overall_timeout),
        read=min(config.read_timeout, overall_timeout),
        write=min(config.write_timeout, overall_timeout),
        pool=min(config.pool_timeout, overall_timeout),
    )


def _materialize_streamed_response(
    response: httpx.Response,
    chunks: list[bytes],
) -> httpx.Response:
    body = b"".join(chunks)
    headers = [
        (k, v)
        for k, v in response.headers.raw
        if k.lower() not in (b"content-encoding", b"transfer-encoding", b"content-length")
    ]
    headers.append((b"content-length", str(len(body)).encode("ascii")))
    return httpx.Response(
        status_code=response.status_code,
        headers=headers,
        content=body,
        request=response.request,
    )


class SyncTransport:
    """Synchronous HTTP transport with IP-pinned SSRF, streaming limits, and deadlines."""

    def __init__(
        self,
        config: AuthConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float | None = None,
    ) -> None:
        self.config = config
        self._default_timeout = timeout if timeout is not None else config.timeout
        self._custom_transport = transport is not None
        if transport is None:
            if config.proxy is not None:
                if not config.trust_proxy:
                    raise ConfigurationError(
                        "Proxy delegates target DNS resolution and cannot guarantee SDK SSRF "
                        "pinning; set trust_proxy=True only for explicitly trusted proxies"
                    )
                validate_proxy_url(
                    config.proxy,
                    issuer=config.issuer,
                    allow_private_network=config.allow_private_network,
                    allowed_local_hosts=config.allowed_local_hosts,
                    resolve_dns=True,
                    context="Proxy",
                )
            effective_transport: httpx.BaseTransport = PinnedSyncTransport(
                issuer=config.issuer,
                allow_private_network=config.allow_private_network,
                allowed_local_hosts=config.allowed_local_hosts,
                verify=config.verify_tls,
                proxy=config.proxy,
            )
        else:
            effective_transport = transport

        self._client = httpx.Client(
            timeout=_build_timeout(config, self._default_timeout),
            verify=config.verify_tls,
            follow_redirects=False,
            trust_env=False,
            headers={"User-Agent": config.user_agent, "Accept": "application/json"},
            transport=effective_transport,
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
        retry_delay: float | None = None,
        respect_retry_after: bool = False,
        attempt_timeout: float | None = None,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        data: Mapping[str, Any] | None = None,
        json: Any = None,
        auth: httpx.Auth | tuple[str, str] | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        total_timeout = timeout if timeout is not None else self._default_timeout
        deadline = time.monotonic() + total_timeout
        if auth is not None or (headers is not None and "authorization" in httpx.Headers(headers)):
            require_issuer_origin(url, self.config.issuer)
        validate_outbound_url(
            url,
            issuer=self.config.issuer,
            allow_private_network=self.config.allow_private_network,
            allowed_local_hosts=self.config.allowed_local_hosts,
            resolve_dns=False,  # Resolved once inside PinnedSyncTransport under deadline
            context=context,
        )
        limit = max_bytes if max_bytes is not None else self.config.max_response_bytes
        attempts = (1 + max(0, retries)) if idempotent else 1
        base_delay = 0.05 if retry_delay is None else max(0.0, retry_delay)
        last_exc: Exception | None = None

        dl_token = set_request_deadline(deadline)
        try:
            for attempt in range(attempts):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AuthUnavailableError(
                        f"{context} request exceeded overall deadline",
                        reason="timeout",
                    )
                per_attempt = (
                    min(remaining, attempt_timeout) if attempt_timeout is not None else remaining
                )
                req_timeout = _build_timeout(self.config, per_attempt)
                try:
                    with self._client.stream(
                        method,
                        url,
                        headers=headers,
                        params=params,
                        data=data,
                        json=json,
                        auth=auth,
                        timeout=req_timeout,
                    ) as response:
                        _check_content_length(response, limit, context)
                        chunks: list[bytes] = []
                        decoded_total = 0
                        for chunk in response.iter_bytes():
                            if time.monotonic() > deadline:
                                raise AuthUnavailableError(
                                    f"{context} response exceeded overall deadline",
                                    reason="timeout",
                                )
                            decoded_total += len(chunk)
                            if decoded_total > limit or response.num_bytes_downloaded > limit:
                                raise ResponseValidationError(
                                    f"{context} response exceeds max size"
                                )
                            chunks.append(chunk)
                        materialized = _materialize_streamed_response(response, chunks)
                except (ResponseValidationError, AuthUnavailableError):
                    raise
                except httpx.TimeoutException as exc:
                    last_exc = exc
                    if attempt + 1 < attempts and time.monotonic() < deadline:
                        delay = _jittered_delay(
                            base_delay, attempt, max(0.0, deadline - time.monotonic())
                        )
                        if delay > 0:
                            time.sleep(delay)
                        continue
                    raise AuthUnavailableError(
                        f"{context} request timed out",
                        reason="timeout",
                    ) from None
                except httpx.TransportError as exc:
                    last_exc = exc
                    if attempt + 1 < attempts and time.monotonic() < deadline:
                        delay = _jittered_delay(
                            base_delay, attempt, max(0.0, deadline - time.monotonic())
                        )
                        if delay > 0:
                            time.sleep(delay)
                        continue
                    reason, detail = _classify_transport_error(exc)
                    raise AuthUnavailableError(f"{context} {detail}", reason=reason) from None

                if attempt + 1 < attempts and time.monotonic() < deadline:
                    remaining_after = deadline - time.monotonic()
                    if materialized.status_code in _RETRYABLE_STATUSES:
                        delay = _jittered_delay(base_delay, attempt, max(0.0, remaining_after))
                        if delay > 0:
                            time.sleep(delay)
                        continue
                    if respect_retry_after and materialized.status_code == 429:
                        retry_after = _parse_retry_after(materialized)
                        wait_for = (
                            _jittered_delay(base_delay, attempt, max(0.0, remaining_after))
                            if retry_after is None
                            else retry_after
                        )
                        if wait_for <= remaining_after:
                            if wait_for > 0:
                                time.sleep(wait_for)
                            continue

                return materialized

            raise AuthUnavailableError(f"{context} request failed") from last_exc
        finally:
            reset_request_deadline(dl_token)


class AsyncTransport:
    """Asynchronous HTTP transport with IP-pinned SSRF, streaming limits, and deadlines."""

    def __init__(
        self,
        config: AuthConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float | None = None,
    ) -> None:
        self.config = config
        self._default_timeout = timeout if timeout is not None else config.timeout
        self._custom_transport = transport is not None
        if transport is None:
            if config.proxy is not None:
                validate_proxy_url(
                    config.proxy,
                    issuer=config.issuer,
                    allow_private_network=config.allow_private_network,
                    allowed_local_hosts=config.allowed_local_hosts,
                    resolve_dns=False,
                    context="Proxy",
                )
                if not config.trust_proxy:
                    raise ConfigurationError(
                        "HTTP proxy delegates target DNS resolution and cannot guarantee SDK SSRF "
                        "pinning; set trust_proxy=True only for explicitly trusted proxies"
                    )
            effective_transport: httpx.AsyncBaseTransport = PinnedAsyncTransport(
                issuer=config.issuer,
                allow_private_network=config.allow_private_network,
                allowed_local_hosts=config.allowed_local_hosts,
                verify=config.verify_tls,
                proxy=config.proxy,
            )
        else:
            effective_transport = transport

        self._client = httpx.AsyncClient(
            timeout=_build_timeout(config, self._default_timeout),
            verify=config.verify_tls,
            follow_redirects=False,
            trust_env=False,
            headers={"User-Agent": config.user_agent, "Accept": "application/json"},
            transport=effective_transport,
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
        retry_delay: float | None = None,
        respect_retry_after: bool = False,
        attempt_timeout: float | None = None,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        data: Mapping[str, Any] | None = None,
        json: Any = None,
        auth: httpx.Auth | tuple[str, str] | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        total_timeout = timeout if timeout is not None else self._default_timeout
        deadline = time.monotonic() + total_timeout
        if auth is not None or (headers is not None and "authorization" in httpx.Headers(headers)):
            require_issuer_origin(url, self.config.issuer)
        validate_outbound_url(
            url,
            issuer=self.config.issuer,
            allow_private_network=self.config.allow_private_network,
            allowed_local_hosts=self.config.allowed_local_hosts,
            resolve_dns=False,  # Resolved non-blockingly in PinnedAsyncTransport
            context=context,
        )
        limit = max_bytes if max_bytes is not None else self.config.max_response_bytes
        attempts = (1 + max(0, retries)) if idempotent else 1
        base_delay = 0.05 if retry_delay is None else max(0.0, retry_delay)
        last_exc: Exception | None = None

        for attempt in range(attempts):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AuthUnavailableError(
                    f"{context} request exceeded overall deadline",
                    reason="timeout",
                )
            per_attempt = (
                min(remaining, attempt_timeout) if attempt_timeout is not None else remaining
            )
            req_timeout = _build_timeout(self.config, per_attempt)
            try:
                async with asyncio.timeout(per_attempt):
                    async with self._client.stream(
                        method,
                        url,
                        headers=headers,
                        params=params,
                        data=data,
                        json=json,
                        auth=auth,
                        timeout=req_timeout,
                    ) as response:
                        _check_content_length(response, limit, context)
                        chunks: list[bytes] = []
                        decoded_total = 0
                        async for chunk in response.aiter_bytes():
                            decoded_total += len(chunk)
                            if decoded_total > limit or response.num_bytes_downloaded > limit:
                                raise ResponseValidationError(
                                    f"{context} response exceeds max size"
                                )
                            chunks.append(chunk)
                        materialized = _materialize_streamed_response(response, chunks)
            except (ResponseValidationError, AuthUnavailableError):
                raise
            except (TimeoutError, httpx.TimeoutException) as exc:
                last_exc = exc
                if attempt + 1 < attempts and time.monotonic() < deadline:
                    delay = _jittered_delay(
                        base_delay, attempt, max(0.0, deadline - time.monotonic())
                    )
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue
                raise AuthUnavailableError(
                    f"{context} request timed out",
                    reason="timeout",
                ) from None
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt + 1 < attempts and time.monotonic() < deadline:
                    delay = _jittered_delay(
                        base_delay, attempt, max(0.0, deadline - time.monotonic())
                    )
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue
                reason, detail = _classify_transport_error(exc)
                raise AuthUnavailableError(f"{context} {detail}", reason=reason) from None

            if attempt + 1 < attempts and time.monotonic() < deadline:
                remaining_after = deadline - time.monotonic()
                if materialized.status_code in _RETRYABLE_STATUSES:
                    delay = _jittered_delay(base_delay, attempt, max(0.0, remaining_after))
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue
                if respect_retry_after and materialized.status_code == 429:
                    retry_after = _parse_retry_after(materialized)
                    wait_for = (
                        _jittered_delay(base_delay, attempt, max(0.0, remaining_after))
                        if retry_after is None
                        else retry_after
                    )
                    if wait_for <= remaining_after:
                        if wait_for > 0:
                            await asyncio.sleep(wait_for)
                        continue

            return materialized

        raise AuthUnavailableError(f"{context} request failed") from last_exc
