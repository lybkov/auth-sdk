"""Minimal dependency-free RESP2 Redis clients (sync and async) for SDK stores."""

from __future__ import annotations

import asyncio
import socket
import ssl
import threading
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlparse

from ..exceptions import AuthUnavailableError


class RedisUnavailableError(AuthUnavailableError):
    """Raised when the application Redis store cannot be reached or fails."""

    code = "session_store_unavailable"


class RedisCommandError(RedisUnavailableError):
    """Raised when Redis returns an error response."""


@dataclass(frozen=True, slots=True)
class RedisEndpoint:
    host: str
    port: int
    username: str | None
    password: str | None
    db: int
    use_tls: bool

    @classmethod
    def parse(cls, url: str) -> RedisEndpoint:
        parsed = urlparse(url)
        if parsed.scheme not in ("redis", "rediss"):
            raise ValueError(f"Unsupported Redis URL scheme: {parsed.scheme!r}")
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 6379
        username = unquote(parsed.username) if parsed.username else None
        password = unquote(parsed.password) if parsed.password else None
        db = 0
        if parsed.path and parsed.path != "/":
            db_str = parsed.path.lstrip("/")
            if not db_str.isdigit():
                raise ValueError(f"Invalid Redis database index: {db_str!r}")
            db = int(db_str)
        return cls(
            host=host,
            port=port,
            username=username,
            password=password,
            db=db,
            use_tls=parsed.scheme == "rediss",
        )


def _encode_command(*args: str | bytes | int | float) -> bytes:
    parts = [f"*{len(args)}\r\n".encode("ascii")]
    for arg in args:
        raw = arg if isinstance(arg, bytes) else str(arg).encode("utf-8")
        parts.append(f"${len(raw)}\r\n".encode("ascii"))
        parts.append(raw)
        parts.append(b"\r\n")
    return b"".join(parts)


class _SyncStreamReader:
    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._buf = bytearray()

    def read_line(self) -> bytes:
        while True:
            idx = self._buf.find(b"\r\n")
            if idx != -1:
                line = bytes(self._buf[:idx])
                del self._buf[: idx + 2]
                return line
            chunk = self._sock.recv(65536)
            if not chunk:
                raise ConnectionError("Redis connection closed")
            self._buf.extend(chunk)

    def read_exact(self, length: int) -> bytes:
        while len(self._buf) < length + 2:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise ConnectionError("Redis connection closed")
            self._buf.extend(chunk)
        data = bytes(self._buf[:length])
        del self._buf[: length + 2]
        return data

    def read_reply(self) -> Any:
        line = self.read_line()
        prefix = line[:1]
        payload = line[1:]
        if prefix == b"+":
            return payload.decode("utf-8")
        if prefix == b"-":
            raise RedisCommandError(payload.decode("utf-8", errors="replace"))
        if prefix == b":":
            return int(payload)
        if prefix == b"$":
            size = int(payload)
            if size == -1:
                return None
            return self.read_exact(size)
        if prefix == b"*":
            count = int(payload)
            if count == -1:
                return None
            return [self.read_reply() for _ in range(count)]
        raise RedisUnavailableError(f"Unexpected RESP prefix: {prefix!r}")


async def _async_read_reply(reader: asyncio.StreamReader) -> Any:
    line = await reader.readuntil(b"\r\n")
    line = line[:-2]
    prefix = line[:1]
    payload = line[1:]
    if prefix == b"+":
        return payload.decode("utf-8")
    if prefix == b"-":
        raise RedisCommandError(payload.decode("utf-8", errors="replace"))
    if prefix == b":":
        return int(payload)
    if prefix == b"$":
        size = int(payload)
        if size == -1:
            return None
        data = await reader.readexactly(size + 2)
        return data[:-2]
    if prefix == b"*":
        count = int(payload)
        if count == -1:
            return None
        return [await _async_read_reply(reader) for _ in range(count)]
    raise RedisUnavailableError(f"Unexpected RESP prefix: {prefix!r}")


class SyncRedisClient:
    """Thread-safe synchronous RESP2 client."""

    def __init__(
        self,
        url: str,
        *,
        socket_timeout: float = 2.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.endpoint = RedisEndpoint.parse(url)
        self.socket_timeout = socket_timeout
        self.ssl_context = ssl_context
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._reader: _SyncStreamReader | None = None

    def _connect(self) -> None:
        raw_sock = socket.create_connection(
            (self.endpoint.host, self.endpoint.port),
            timeout=self.socket_timeout,
        )
        raw_sock.settimeout(self.socket_timeout)
        if self.endpoint.use_tls:
            ctx = self.ssl_context or ssl.create_default_context()
            sock: socket.socket = ctx.wrap_socket(raw_sock, server_hostname=self.endpoint.host)
        else:
            sock = raw_sock
        reader = _SyncStreamReader(sock)
        if self.endpoint.password is not None:
            if self.endpoint.username is not None:
                cmd = _encode_command("AUTH", self.endpoint.username, self.endpoint.password)
                sock.sendall(cmd)
            else:
                sock.sendall(_encode_command("AUTH", self.endpoint.password))
            reader.read_reply()
        if self.endpoint.db != 0:
            sock.sendall(_encode_command("SELECT", self.endpoint.db))
            reader.read_reply()
        self._sock = sock
        self._reader = reader

    def close(self) -> None:
        with self._lock:
            if self._sock is not None:
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None
                self._reader = None

    def execute(self, *args: str | bytes | int | float) -> Any:
        with self._lock:
            if self._sock is None or self._reader is None:
                try:
                    self._connect()
                except RedisUnavailableError:
                    raise
                except Exception as exc:
                    self._sock = None
                    self._reader = None
                    raise RedisUnavailableError("Redis connection failed") from exc
            assert self._sock is not None and self._reader is not None
            try:
                self._sock.sendall(_encode_command(*args))
                return self._reader.read_reply()
            except RedisCommandError:
                raise
            except Exception as exc:
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None
                self._reader = None
                raise RedisUnavailableError("Redis operation failed") from exc


class AsyncRedisClient:
    """Coroutine-safe asynchronous RESP2 client."""

    def __init__(
        self,
        url: str,
        *,
        socket_timeout: float = 2.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.endpoint = RedisEndpoint.parse(url)
        self.socket_timeout = socket_timeout
        self.ssl_context = ssl_context
        self._lock: asyncio.Lock | None = None
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None

    def _guard(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def _connect(self) -> None:
        ctx = (self.ssl_context or ssl.create_default_context()) if self.endpoint.use_tls else None
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.endpoint.host, self.endpoint.port, ssl=ctx),
            timeout=self.socket_timeout,
        )
        if self.endpoint.password is not None:
            if self.endpoint.username is not None:
                cmd = _encode_command("AUTH", self.endpoint.username, self.endpoint.password)
                writer.write(cmd)
            else:
                writer.write(_encode_command("AUTH", self.endpoint.password))
            await asyncio.wait_for(writer.drain(), timeout=self.socket_timeout)
            await asyncio.wait_for(_async_read_reply(reader), timeout=self.socket_timeout)
        if self.endpoint.db != 0:
            writer.write(_encode_command("SELECT", self.endpoint.db))
            await asyncio.wait_for(writer.drain(), timeout=self.socket_timeout)
            await asyncio.wait_for(_async_read_reply(reader), timeout=self.socket_timeout)
        self._reader = reader
        self._writer = writer

    async def aclose(self) -> None:
        async with self._guard():
            if self._writer is not None:
                self._writer.close()
                try:
                    await self._writer.wait_closed()
                except OSError:
                    pass
                self._reader = None
                self._writer = None

    async def execute(self, *args: str | bytes | int | float) -> Any:
        async with self._guard():
            if self._reader is None or self._writer is None:
                try:
                    await self._connect()
                except RedisUnavailableError:
                    raise
                except Exception as exc:
                    self._reader = None
                    self._writer = None
                    raise RedisUnavailableError("Redis connection failed") from exc
            assert self._reader is not None and self._writer is not None
            try:
                self._writer.write(_encode_command(*args))
                await asyncio.wait_for(self._writer.drain(), timeout=self.socket_timeout)
                return await asyncio.wait_for(
                    _async_read_reply(self._reader), timeout=self.socket_timeout
                )
            except RedisCommandError:
                raise
            except Exception as exc:
                self._writer.close()
                self._reader = None
                self._writer = None
                raise RedisUnavailableError("Redis operation failed") from exc
