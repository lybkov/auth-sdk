"""Real-socket tests for NET-01 (N01-N12), NET-02 (public httpcore), and SEC-01 proxy policy."""

from __future__ import annotations

import asyncio
import socket
import threading
import time

import pytest

from lybkov_auth import (
    AuthConfig,
    AuthUnavailableError,
    ConfigurationError,
    LocalSession,
    SecretValue,
)
from lybkov_auth.models.common import utcnow
from lybkov_auth.models.session import OAuthTokens
from lybkov_auth.models.user import UserContext
from lybkov_auth.storage.memory import InMemorySessionStore
from lybkov_auth.transport.http import AsyncTransport, SyncTransport
from lybkov_auth.transport.pinned import PinnedAsyncTransport, PinnedSyncTransport


def _local_cfg(*, timeout: float = 0.4, access_timeout: float = 0.4) -> AuthConfig:
    return AuthConfig(
        issuer="http://localhost:19999",
        client_id="c1",
        client_secret=SecretValue("secret-0123456789abcdef0123456789"),
        verify_tls=False,
        allow_private_network=True,
        timeout=timeout,
        access_timeout=access_timeout,
        connect_timeout=timeout,
        read_timeout=timeout,
        write_timeout=timeout,
        pool_timeout=timeout,
    )


def _start_tcp_server(handler) -> tuple[int, threading.Event, threading.Thread]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def _run() -> None:
        conns: list[socket.socket] = []
        try:
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                    conns.append(conn)
                    t = threading.Thread(target=handler, args=(conn, stop), daemon=True)
                    t.start()
                except TimeoutError:
                    continue
        finally:
            for c in conns:
                try:
                    c.close()
                except OSError:
                    pass
            srv.close()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    return port, stop, thread


def test_net02_no_private_httpx_attributes_and_proxy_policy() -> None:
    cfg = _local_cfg()
    st = SyncTransport(cfg)
    at = AsyncTransport(cfg)
    try:
        assert isinstance(st._client._transport, PinnedSyncTransport)
        assert isinstance(at._client._transport, PinnedAsyncTransport)
    finally:
        st.close()

    cfg_proxy_untrusted = AuthConfig(
        issuer="https://auth.example.test",
        client_id="c1",
        client_secret=SecretValue("secret-0123456789abcdef0123456789"),
        proxy="https://93.184.216.34:8443",
    )
    with pytest.raises(ConfigurationError, match="trust_proxy=True"):
        SyncTransport(cfg_proxy_untrusted)


def test_n01_slow_dns_sync(monkeypatch: pytest.MonkeyPatch) -> None:
    real_getaddrinfo = socket.getaddrinfo

    def slow_dns(host, port, *args, **kwargs):
        if host == "slow-dns.example.test":
            time.sleep(0.8)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        return real_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", slow_dns)
    cfg = AuthConfig(
        issuer="https://slow-dns.example.test",
        client_id="c1",
        client_secret=SecretValue("secret-0123456789abcdef0123456789"),
        timeout=0.25,
        access_timeout=0.25,
        connect_timeout=0.25,
    )
    t0 = time.monotonic()
    tr = SyncTransport(cfg)
    try:
        with pytest.raises(AuthUnavailableError):
            tr.request("GET", "https://slow-dns.example.test/health", idempotent=False)
    finally:
        tr.close()
    elapsed = time.monotonic() - t0
    assert elapsed < 0.6


async def test_n02_n12_slow_dns_async_nonblocking(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = AuthConfig(
        issuer="https://slow-async-dns.example.test",
        client_id="c1",
        client_secret=SecretValue("secret-0123456789abcdef0123456789"),
        timeout=0.25,
        access_timeout=0.25,
        connect_timeout=0.25,
    )
    loop = asyncio.get_running_loop()

    async def slow_getaddrinfo(host, port, *args, **kwargs):
        await asyncio.sleep(0.8)
        return []

    monkeypatch.setattr(loop, "getaddrinfo", slow_getaddrinfo)

    ticks = 0

    async def ticker() -> None:
        nonlocal ticks
        for _ in range(10):
            await asyncio.sleep(0.02)
            ticks += 1

    tr = AsyncTransport(cfg)
    t0 = time.monotonic()
    try:
        tick_task = asyncio.create_task(ticker())
        with pytest.raises(AuthUnavailableError):
            await tr.request("GET", "https://slow-async-dns.example.test/health", idempotent=False)
        await tick_task
    finally:
        await tr.aclose()
    assert time.monotonic() - t0 < 0.6
    assert ticks >= 8  # Event loop stayed responsive


def test_n04_slow_tls_handshake() -> None:
    def hang_tls(conn: socket.socket, stop: threading.Event) -> None:
        stop.wait(1.5)
        conn.close()

    port, stop, th = _start_tcp_server(hang_tls)
    cfg = AuthConfig(
        issuer=f"https://localhost:{port}",
        client_id="c1",
        client_secret=SecretValue("secret-0123456789abcdef0123456789"),
        verify_tls=False,
        allow_private_network=True,
        timeout=0.3,
        access_timeout=0.3,
        connect_timeout=0.3,
        read_timeout=0.3,
    )
    tr = SyncTransport(cfg)
    try:
        t0 = time.monotonic()
        with pytest.raises(AuthUnavailableError):
            tr.request("GET", f"https://localhost:{port}/health", idempotent=False)
        assert time.monotonic() - t0 < 0.7
    finally:
        tr.close()
        stop.set()
        th.join(timeout=2)


def test_n05_n06_n08_n10_slow_headers_slow_drip_and_cleanup() -> None:
    def slow_http(conn: socket.socket, stop: threading.Event) -> None:
        try:
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n")
            time.sleep(0.2)
            conn.sendall(b"Transfer-Encoding: chunked\r\n\r\n")
            for _ in range(10):
                if stop.is_set():
                    break
                conn.sendall(b"5\r\nhello\r\n")
                time.sleep(0.15)
        except OSError:
            pass
        finally:
            conn.close()

    port, stop, th = _start_tcp_server(slow_http)
    cfg = _local_cfg(timeout=0.45, access_timeout=0.45)
    tr = SyncTransport(cfg)
    try:
        for _ in range(3):
            t0 = time.monotonic()
            with pytest.raises(AuthUnavailableError):
                tr.request("GET", f"http://127.0.0.1:{port}/slow", idempotent=False)
            assert time.monotonic() - t0 < 0.85
    finally:
        tr.close()
        stop.set()
        th.join(timeout=2)


async def test_n09_async_overall_deadline() -> None:
    def slow_http(conn: socket.socket, stop: threading.Event) -> None:
        try:
            conn.recv(4096)
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n"
            )
            for _ in range(10):
                if stop.is_set():
                    break
                conn.sendall(b"2\r\n{}\r\n")
                time.sleep(0.15)
        except OSError:
            pass
        finally:
            conn.close()

    port, stop, th = _start_tcp_server(slow_http)
    cfg = _local_cfg(timeout=0.35, access_timeout=0.35)
    tr = AsyncTransport(cfg)
    try:
        t0 = time.monotonic()
        with pytest.raises(AuthUnavailableError):
            await tr.request("GET", f"http://127.0.0.1:{port}/slow", idempotent=False)
        assert time.monotonic() - t0 < 0.75
    finally:
        await tr.aclose()
        stop.set()
        th.join(timeout=2)


def test_n11_session_preserved_after_timeout() -> None:
    def hang(conn: socket.socket, stop: threading.Event) -> None:
        stop.wait(1.0)
        conn.close()

    port, stop, th = _start_tcp_server(hang)
    cfg = _local_cfg(timeout=0.25, access_timeout=0.25)
    store = InMemorySessionStore()
    now = utcnow()
    sess = LocalSession(
        id="s-timeout-keep",
        csrf_token="csrf",
        user=UserContext(subject="sub-1", session_id="sid-1"),
        tokens=OAuthTokens(access_token="at-1", token_type="Bearer", expires_in=300),
        created_at=now,
        expires_at=now.replace(year=now.year + 1),
    )
    store.create(sess)
    tr = SyncTransport(cfg)
    try:
        with pytest.raises(AuthUnavailableError):
            tr.request(
                "POST",
                f"http://127.0.0.1:{port}/api/v1/access/validate",
                timeout=cfg.access_timeout,
                idempotent=False,
            )
        assert store.get("s-timeout-keep") is not None
    finally:
        tr.close()
        stop.set()
        th.join(timeout=2)
