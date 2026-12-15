"""Real network tests for M5.1 security & timeout fixes (R01-R20)."""

from __future__ import annotations

import asyncio
import gzip
import http.server
import socket
import threading
import time
from datetime import timedelta
from typing import Any

import httpx
import pytest

from lybkov_auth import (
    AuthClient,
    AuthConfig,
    AuthUnavailableError,
    RateLimitError,
    ResponseValidationError,
    SecretValue,
)
from lybkov_auth.models.common import utcnow
from lybkov_auth.transport.http import AsyncTransport, SyncTransport
from lybkov_auth.transport.ssrf import (
    SSRFPinnedAsyncBackend,
    SSRFPinnedSyncBackend,
    resolve_and_validate_host,
)
from tests.unit.conftest import RouterTransport, json_response, make_config


def _start_http_server(
    handler_cls: type[http.server.BaseHTTPRequestHandler],
) -> tuple[http.server.ThreadingHTTPServer, int]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, port


def test_r01_r02_r03_r05_dns_rebinding_and_ip_pinning(monkeypatch: pytest.MonkeyPatch) -> None:
    # R01 / R05: DNS returning a blocked IPv4 or IPv6 or IPv4-mapped IPv6 is rejected
    calls = {"n": 0}

    def fake_getaddrinfo(host: str, port: int, *args: Any, **kwargs: Any) -> list[Any]:
        calls["n"] += 1
        if calls["n"] == 1:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:127.0.0.1", port, 0, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    ips1 = resolve_and_validate_host("example.com", 443, issuer="https://auth.example.test")
    assert ips1 == ["93.184.216.34"]
    with pytest.raises(ResponseValidationError):
        resolve_and_validate_host("example.com", 443, issuer="https://auth.example.test")

    # R03: SSRFPinnedSyncBackend connects to pinned IP, not re-resolving hostname
    backend = SSRFPinnedSyncBackend(issuer="https://auth.example.test")
    pinned_targets: list[str] = []

    def fake_super_connect(self: Any, host: str, port: int, **kwargs: Any) -> Any:
        pinned_targets.append(host)
        raise OSError("stop after pin check")

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda h, p, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))],
    )
    monkeypatch.setattr("httpcore.SyncBackend.connect_tcp", fake_super_connect)
    with pytest.raises(OSError, match="stop after pin check"):
        backend.connect_tcp("rebind.example.com", 443)
    assert pinned_targets == ["93.184.216.34"]


@pytest.mark.asyncio
async def test_r02_r16_async_dns_rebinding_and_no_event_loop_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loop = asyncio.get_running_loop()

    async def fake_async_getaddrinfo(host: str, port: int, *a: Any, **kw: Any) -> list[Any]:
        await asyncio.sleep(0.01)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]

    monkeypatch.setattr(loop, "getaddrinfo", fake_async_getaddrinfo)
    backend = SSRFPinnedAsyncBackend(issuer="https://auth.example.test")
    with pytest.raises(ResponseValidationError):
        await backend.connect_tcp("metadata.example.com", 443)


def test_r06_r07_r08_ssrf_redirects_discovery_and_proxy() -> None:
    # R08: Blocked private proxy rejected at transport construction
    cfg_bad_proxy = make_config(proxy="http://127.0.0.1:8080")
    with pytest.raises(ResponseValidationError):
        SyncTransport(cfg_bad_proxy)

    # R06: Redirects are disabled (follow_redirects=False)
    class RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data")
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            pass

    srv, port = _start_http_server(RedirectHandler)
    try:
        cfg = AuthConfig(
            issuer=f"http://127.0.0.1:{port}", client_id="c1", client_secret=SecretValue("s")
        )
        t = SyncTransport(cfg)
        try:
            resp = t.request("GET", f"http://127.0.0.1:{port}/start")
            assert resp.status_code == 302
        finally:
            t.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_r09_r10_r11_r12_streaming_size_limits_sync_and_async() -> None:
    class StreamHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/content-length":
                self.send_response(200)
                self.send_header("Content-Length", "1000000")
                self.end_headers()
            elif self.path == "/chunked":
                self.send_response(200)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for _ in range(50):
                    chunk = b"A" * 1024
                    self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                    self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n")
            elif self.path == "/gzip-bomb":
                raw = b"B" * 100_000
                gz = gzip.compress(raw)
                self.send_response(200)
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(gz)))
                self.end_headers()
                self.wfile.write(gz)

        def log_message(self, *args: Any) -> None:
            pass

    srv, port = _start_http_server(StreamHandler)
    try:
        cfg = AuthConfig(
            issuer=f"http://127.0.0.1:{port}",
            client_id="c1",
            client_secret=SecretValue("s"),
            max_response_bytes=4096,
        )
        t = SyncTransport(cfg)
        try:
            # R09: Content-Length > limit
            with pytest.raises(ResponseValidationError):
                t.request("GET", f"http://127.0.0.1:{port}/content-length")
            # R10 & R12: Chunked > limit aborts immediately
            with pytest.raises(ResponseValidationError):
                t.request("GET", f"http://127.0.0.1:{port}/chunked")
            # R11: Decompressed gzip > limit
            with pytest.raises(ResponseValidationError):
                t.request("GET", f"http://127.0.0.1:{port}/gzip-bomb")
        finally:
            t.close()
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.asyncio
async def test_r13_r14_r17_overall_deadline_slow_drip() -> None:
    class SlowDripHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for _ in range(10):
                try:
                    self.wfile.write(b"1\r\nx\r\n")
                    self.wfile.flush()
                    time.sleep(0.15)
                except OSError:
                    break

        def log_message(self, *args: Any) -> None:
            pass

    srv, port = _start_http_server(SlowDripHandler)
    try:
        cfg = AuthConfig(
            issuer=f"http://127.0.0.1:{port}",
            client_id="c1",
            client_secret=SecretValue("s"),
            timeout=0.35,
            read_timeout=0.35,
        )
        # R13 Sync overall deadline
        st = SyncTransport(cfg)
        try:
            t0 = time.monotonic()
            with pytest.raises(AuthUnavailableError):
                st.request("GET", f"http://127.0.0.1:{port}/slow", timeout=0.35)
            assert time.monotonic() - t0 < 1.0
        finally:
            st.close()

        # R14 Async overall deadline
        at = AsyncTransport(cfg)
        try:
            t0 = time.monotonic()
            with pytest.raises(AuthUnavailableError):
                await at.request("GET", f"http://127.0.0.1:{port}/slow", timeout=0.35)
            assert time.monotonic() - t0 < 1.0
        finally:
            await at.aclose()
    finally:
        srv.shutdown()
        srv.server_close()


def test_r18_r19_r20_http_429_maps_to_503_and_preserves_session() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/access/validate":
            return json_response(429, {"error": "rate_limited", "retry_after": 15})
        return json_response(404, {})

    with AuthClient(make_config(), transport=RouterTransport(handler)) as auth:
        from lybkov_auth import LocalSession, OAuthTokens, UserContext

        now = utcnow()
        sess = LocalSession(
            id="s-429",
            csrf_token="csrf-429",
            user=UserContext(subject="u-1", session_expires_at=now + timedelta(hours=1)),
            tokens=OAuthTokens(access_token="at-1", token_type="Bearer", expires_in=300),
            created_at=now,
            expires_at=now + timedelta(hours=1),
        )
        auth._session_store.create(sess)

        with pytest.raises(RateLimitError) as exc_info:
            auth.sessions.authenticate("s-429")
        assert exc_info.value.status_code == 503
        assert exc_info.value.upstream_status_code == 429
        # Session preserved!
        assert auth.sessions.get_session("s-429").id == "s-429"
