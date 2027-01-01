"""M02 GAP-01 tests: real HTTP and SOCKS5/SOCKS5H proxy routing for Auth-SDK."""

from __future__ import annotations

import json
import socket
import struct
import threading
from urllib.parse import urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest

from lybkov_auth import AsyncAuthClient, AuthClient, AuthConfig, SecretValue
from lybkov_auth.exceptions import AuthUnavailableError, ConfigurationError


class _TargetHandler(BaseHTTPRequestHandler):
    requests_seen: list[str] = []

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        type(self).requests_seen.append(f"GET {path}")
        host_hdr = self.headers.get("Host") or f"127.0.0.1:{self.server.server_address[1]}"
        iss = f"http://{host_hdr}"
        if path == "/.well-known/openid-configuration":
            body = json.dumps(
                {
                    "issuer": iss,
                    "authorization_endpoint": f"{iss}/authorize",
                    "token_endpoint": f"{iss}/token",
                    "jwks_uri": f"{iss}/jwks.json",
                    "introspection_endpoint": f"{iss}/introspect",
                    "userinfo_endpoint": f"{iss}/userinfo",
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/userinfo":
            body = json.dumps({"sub": "u-1", "name": "Proxy User"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        type(self).requests_seen.append(f"POST {path}")
        length = int(self.headers.get("Content-Length") or "0")
        _ = self.rfile.read(length)
        if path == "/token":
            body = json.dumps(
                {
                    "access_token": "at-proxied",
                    "token_type": "Bearer",
                    "expires_in": 300,
                    "refresh_token": "rt-proxied",
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path.endswith(("/introspect", "/access/validate")):
            body = json.dumps({"active": True, "sub": "u-1", "allowed": True, "scopes": ["openid"], "permissions": [], "roles": ["owner"]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


def _pipe(a: socket.socket, b: socket.socket) -> None:
    try:
        while True:
            data = a.recv(4096)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


class _MiniSocks5Proxy:
    """Minimal RFC 1928 / RFC 1929 SOCKS5 proxy recording ATYP & target host."""

    def __init__(self, target_port: int, *, auth: tuple[str, str] | None = None) -> None:
        self.target_port = target_port
        self.auth = auth
        self.atyp_seen: list[int] = []
        self.hosts_seen: list[str] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self.port = self._sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop:
            try:
                self._sock.settimeout(0.2)
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            ver, nmethods = conn.recv(2)
            if ver != 5:
                conn.close()
                return
            methods = conn.recv(nmethods)
            if self.auth is not None:
                if 2 not in methods:
                    conn.sendall(b"\x05\xff")
                    conn.close()
                    return
                conn.sendall(b"\x05\x02")
                _u_ver = conn.recv(1)
                ulen = conn.recv(1)[0]
                user = conn.recv(ulen).decode("utf-8")
                plen = conn.recv(1)[0]
                pw = conn.recv(plen).decode("utf-8")
                if (user, pw) != self.auth:
                    conn.sendall(b"\x01\x01")
                    conn.close()
                    return
                conn.sendall(b"\x01\x00")
            else:
                conn.sendall(b"\x05\x00")

            hdr = conn.recv(4)
            if len(hdr) < 4:
                conn.close()
                return
            _, cmd, _, atyp = hdr
            if cmd != 1:
                conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                conn.close()
                return
            self.atyp_seen.append(atyp)
            if atyp == 1:
                host = socket.inet_ntoa(conn.recv(4))
            elif atyp == 3:
                dlen = conn.recv(1)[0]
                host = conn.recv(dlen).decode("utf-8")
            else:
                conn.close()
                return
            port = struct.unpack("!H", conn.recv(2))[0]
            self.hosts_seen.append(f"{host}:{port}")

            upstream = socket.create_connection(("127.0.0.1", self.target_port), timeout=5.0)
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", port))
            threading.Thread(target=_pipe, args=(conn, upstream), daemon=True).start()
            threading.Thread(target=_pipe, args=(upstream, conn), daemon=True).start()
        except Exception:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop = True
        try:
            self._sock.close()
        except OSError:
            pass


class _MiniHttpProxy:
    """Minimal HTTP forward proxy for local HTTP issuer tests."""

    def __init__(self, target_port: int) -> None:
        self.target_port = target_port
        self.requests_seen: list[str] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self.port = self._sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop:
            try:
                self._sock.settimeout(0.2)
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            raw = conn.recv(8192)
            if not raw:
                conn.close()
                return
            first_line = raw.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
            self.requests_seen.append(first_line)
            upstream = socket.create_connection(("127.0.0.1", self.target_port), timeout=5.0)
            upstream.sendall(raw)
            threading.Thread(target=_pipe, args=(conn, upstream), daemon=True).start()
            threading.Thread(target=_pipe, args=(upstream, conn), daemon=True).start()
        except Exception:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop = True
        try:
            self._sock.close()
        except OSError:
            pass


@pytest.fixture()
def target_server():
    _TargetHandler.requests_seen = []
    srv = HTTPServer(("127.0.0.1", 0), _TargetHandler)
    port = srv.server_address[1]
    srv.issuer_url = f"http://127.0.0.1:{port}"  # type: ignore[attr-defined]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        yield srv, port
    finally:
        srv.shutdown()
        srv.server_close()


def _cfg(port: int, *, host: str = "127.0.0.1", proxy: str | None = None, trust_proxy: bool = False) -> AuthConfig:
    return AuthConfig(
        issuer=f"http://{host}:{port}",
        client_id="cid",
        client_secret=SecretValue("sec"),
        redirect_uri=f"http://{host}:{port}/cb",
        verify_tls=False,
        cookie_secure=False,
        allow_private_network=True,
        allowed_local_hosts=("127.0.0.1", "localhost", "proxy-remote.test"),
        proxy=proxy,
        trust_proxy=trust_proxy,
    )


def test_t01_direct_without_proxy(target_server) -> None:
    _, port = target_server
    with AuthClient(_cfg(port)) as client:
        doc = client.discovery.get_discovery()
        assert doc["issuer"] == f"http://127.0.0.1:{port}"
    assert "GET /.well-known/openid-configuration" in _TargetHandler.requests_seen


def test_t02_http_proxy_real_routing(target_server) -> None:
    _, port = target_server
    proxy = _MiniHttpProxy(port)
    try:
        with AuthClient(_cfg(port, proxy=f"http://127.0.0.1:{proxy.port}", trust_proxy=True)) as client:
            doc = client.discovery.get_discovery()
            assert doc["issuer"] == f"http://127.0.0.1:{port}"
        assert len(proxy.requests_seen) >= 1
    finally:
        proxy.close()


def test_t03_socks5_real_routing(target_server) -> None:
    _, port = target_server
    proxy = _MiniSocks5Proxy(port)
    try:
        with AuthClient(_cfg(port, proxy=f"socks5://127.0.0.1:{proxy.port}", trust_proxy=True)) as client:
            tokens = client.oauth.refresh_tokens("rt-1")
            assert tokens.access_token == "at-proxied"
        assert 1 in proxy.atyp_seen
    finally:
        proxy.close()


@pytest.mark.asyncio
async def test_t04_t05_t06_t08_t09_socks5h_auth_and_remote_dns(target_server) -> None:
    _, port = target_server
    proxy = _MiniSocks5Proxy(port, auth=("u1", "p1"))
    try:
        cfg = _cfg(
            port,
            host="localhost",
            proxy=f"socks5h://u1:p1@127.0.0.1:{proxy.port}",
            trust_proxy=True,
        )
        assert "p1" not in repr(cfg)
        async with AsyncAuthClient(cfg) as client:
            doc = await client.discovery.get_discovery()
            assert doc["token_endpoint"] == f"http://localhost:{port}/token"
            res = await client.access.validate("at-proxied")
            assert res.allowed is True
            tokens = await client.oauth.refresh_tokens("rt-1")
            assert tokens.access_token == "at-proxied"
            # Unresolvable local domain routed via SOCKS5H proves remote DNS (ATYP=3):
            resp = await client._transport.request("GET", f"http://proxy-remote.test:{port}/userinfo", context="userinfo")
            assert resp.status_code == 200
        assert 3 in proxy.atyp_seen
        assert f"proxy-remote.test:{port}" in proxy.hosts_seen
    finally:
        proxy.close()


def test_t05_t10_proxy_auth_failure_and_no_direct_fallback(target_server) -> None:
    _, port = target_server
    proxy = _MiniSocks5Proxy(port, auth=("u1", "p1"))
    try:
        cfg = _cfg(
            port,
            proxy=f"socks5h://u1:wrongpass@127.0.0.1:{proxy.port}",
            trust_proxy=True,
        )
        with AuthClient(cfg) as client:
            with pytest.raises(AuthUnavailableError) as exc_info:
                client.discovery.get_discovery()
            assert "wrongpass" not in str(exc_info.value)
        assert _TargetHandler.requests_seen == []
    finally:
        proxy.close()


def test_t07_dead_proxy_never_falls_back_to_direct(target_server) -> None:
    _, port = target_server
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    dead_port = sock.getsockname()[1]
    sock.close()
    cfg = _cfg(port, proxy=f"socks5h://127.0.0.1:{dead_port}", trust_proxy=True)
    with AuthClient(cfg) as client:
        with pytest.raises(AuthUnavailableError):
            client.discovery.get_discovery()
    assert _TargetHandler.requests_seen == []


def test_t11_trust_proxy_required_and_invalid_scheme_rejected() -> None:
    with pytest.raises(ConfigurationError):
        AuthConfig(issuer="https://auth.lybkov.ru", proxy="ftp://127.0.0.1:21", trust_proxy=True)
    cfg = AuthConfig(issuer="https://auth.lybkov.ru", proxy="socks5h://proxy.example.com:1080", trust_proxy=False)
    with pytest.raises(ConfigurationError, match="trust_proxy"):
        AuthClient(cfg)
