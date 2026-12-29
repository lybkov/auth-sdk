from __future__ import annotations

import asyncio
import json
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from lybkov_auth.config import AuthConfig, SecretValue
from lybkov_auth.exceptions import AuthUnavailableError, RateLimitError
from lybkov_auth.permissions.access import AccessValidator, AsyncAccessValidator
from lybkov_auth.transport import AsyncTransport, SyncTransport


def _make_config(**overrides: object) -> AuthConfig:
    defaults: dict[str, object] = {
        "issuer": "https://auth.lybkov.ru",
        "client_id": "app-1",
        "client_secret": SecretValue("secret-1"),
        "redirect_uri": "https://app.lybkov.ru/callback",
        "access_retry_delay_seconds": 0.01,
    }
    defaults.update(overrides)
    return AuthConfig(**defaults)  # type: ignore[arg-type]


def _ok_payload(sub: str = "user-1") -> bytes:
    return json.dumps(
        {
            "active": True,
            "allowed": True,
            "sub": sub,
            "iss": "https://auth.lybkov.ru",
            "username": "owner",
            "roles": ["owner"],
            "scopes": ["openid", "profile"],
            "permissions": ["read"],
        }
    ).encode("utf-8")


def test_access_config_defaults_and_env() -> None:
    cfg = AuthConfig(
        issuer="https://auth.lybkov.ru",
        client_id="app-1",
        client_secret=SecretValue("s"),
        redirect_uri="https://app.lybkov.ru/callback",
    )
    assert cfg.access_timeout == 3.0
    assert cfg.access_operation_timeout == 8.0
    assert cfg.access_retries == 1
    assert cfg.access_retry_delay_seconds == 0.3

    env_cfg = AuthConfig.from_env(
        environ={
            "LYBKOV_AUTH_ISSUER": "https://auth.lybkov.ru",
            "LYBKOV_AUTH_CLIENT_ID": "app-1",
            "LYBKOV_AUTH_CLIENT_SECRET": "s",
            "LYBKOV_AUTH_REDIRECT_URI": "https://app.lybkov.ru/callback",
            "LYBKOV_AUTH_ACCESS_TIMEOUT": "2.5",
            "LYBKOV_AUTH_ACCESS_OPERATION_TIMEOUT": "6.0",
            "LYBKOV_AUTH_ACCESS_RETRIES": "2",
            "LYBKOV_AUTH_ACCESS_RETRY_DELAY_SECONDS": "0.15",
        }
    )
    assert env_cfg.access_timeout == 2.5
    assert env_cfg.access_operation_timeout == 6.0
    assert env_cfg.access_retries == 2
    assert env_cfg.access_retry_delay_seconds == 0.15


@pytest.mark.asyncio
async def test_async_access_retries_503_and_429_respecting_retry_after() -> None:
    calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(503, json={"error": "unavailable"})
        if calls == 2:
            return httpx.Response(
                429, headers={"Retry-After": "0.01"}, json={"error": "rate_limited"}
            )
        return httpx.Response(200, content=_ok_payload())

    cfg = _make_config(access_retries=2, access_operation_timeout=3.0)
    transport = AsyncTransport(cfg, transport=httpx.MockTransport(handler))
    validator = AsyncAccessValidator(cfg, transport)
    try:
        decision = await validator.validate("tok-1")
        assert decision.active is True
        assert calls == 3
    finally:
        await transport.aclose()


@pytest.mark.asyncio
async def test_async_access_429_exceeding_budget_fails_immediately() -> None:
    calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(429, headers={"Retry-After": "30"}, json={"error": "rate_limited"})

    cfg = _make_config(access_retries=2, access_timeout=1.0, access_operation_timeout=1.5)
    transport = AsyncTransport(cfg, transport=httpx.MockTransport(handler))
    validator = AsyncAccessValidator(cfg, transport)
    try:
        with pytest.raises(RateLimitError) as exc_info:
            await validator.validate("tok-1")
        assert exc_info.value.retry_after == 30.0
        assert calls == 1
    finally:
        await transport.aclose()


@pytest.mark.asyncio
async def test_async_single_flight_deduplicates_concurrent_only_and_never_caches() -> None:
    calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        await asyncio.sleep(0.03)
        return httpx.Response(200, content=_ok_payload())

    cfg = _make_config(access_retries=0, access_cache_enabled=False)
    transport = AsyncTransport(cfg, transport=httpx.MockTransport(handler))
    validator = AsyncAccessValidator(cfg, transport)
    try:
        d1, d2, d3 = await asyncio.gather(
            validator.validate("tok-same", required_scopes=("openid",)),
            validator.validate("tok-same", required_scopes=("openid",)),
            validator.validate("tok-other", required_scopes=("openid",)),
        )
        assert d1.active and d2.active and d3.active
        assert calls == 2

        await validator.validate("tok-same", required_scopes=("openid",))
        assert calls == 3
    finally:
        await transport.aclose()


def test_sync_single_flight_deduplicates_concurrent() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        import time

        time.sleep(0.03)
        return httpx.Response(200, content=_ok_payload())

    cfg = _make_config(access_retries=0, access_cache_enabled=False)
    transport = SyncTransport(cfg, transport=httpx.MockTransport(handler))
    validator = AccessValidator(cfg, transport)
    try:
        with ThreadPoolExecutor(max_workers=3) as pool:
            futs = [pool.submit(validator.validate, "tok-sync") for _ in range(3)]
            results = [f.result() for f in futs]
        assert all(r.active for r in results)
        assert calls == 1
    finally:
        transport.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("exc_factory", "expected_reason"),
    [
        (lambda: socket.gaierror("dns fail"), "dns_error"),
        (lambda: ssl.SSLError("tls fail"), "tls_error"),
        (lambda: OSError("conn reset"), "network_error"),
    ],
)
async def test_transport_error_reason_classification(
    exc_factory: object,
    expected_reason: str,
) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connect failed") from exc_factory()  # type: ignore[operator]

    cfg = _make_config(access_retries=0, access_cache_enabled=False)
    transport = AsyncTransport(cfg, transport=httpx.MockTransport(handler))
    validator = AsyncAccessValidator(cfg, transport)
    try:
        with pytest.raises(AuthUnavailableError) as exc_info:
            await validator.validate("tok-1")
        assert exc_info.value.reason == expected_reason
    finally:
        await transport.aclose()


@pytest.mark.asyncio
async def test_single_flight_high_concurrency_isolation_and_cancellation() -> None:
    calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        await asyncio.sleep(0.04)
        return httpx.Response(200, content=_ok_payload())

    cfg = _make_config(access_retries=0, access_cache_enabled=False)
    transport = AsyncTransport(cfg, transport=httpx.MockTransport(handler))
    validator = AsyncAccessValidator(cfg, transport)
    try:
        # T04 + T05: 20 concurrent calls across 2 tokens and 2 permission sets -> 3 upstream calls
        tasks = [
            *[validator.validate("tok-a", required_permissions=("read",)) for _ in range(10)],
            *[validator.validate("tok-a", required_permissions=("write",)) for _ in range(5)],
            *[validator.validate("tok-b", required_permissions=("read",)) for _ in range(5)],
        ]
        results = await asyncio.gather(*tasks)
        assert all(r.active for r in results)
        assert calls == 3
        assert len(validator._inflight) == 0

        # T06: leader cancellation frees _inflight and does not hang/leak
        leader = asyncio.create_task(validator.validate("tok-cancel"))
        await asyncio.sleep(0.005)
        leader.cancel()
        with pytest.raises(asyncio.CancelledError):
            await leader
        assert len(validator._inflight) == 0

        # Subsequent call succeeds cleanly
        res = await validator.validate("tok-cancel")
        assert res.active is True
        assert calls == 5
    finally:
        await transport.aclose()

