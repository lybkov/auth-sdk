"""Public-API httpx transports backed by httpcore pools with pinned SSRF backends."""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from typing import Any
from urllib.parse import unquote, urlsplit, urlunsplit

import httpcore
import httpx

from .ssrf import SSRFPinnedAsyncBackend, SSRFPinnedSyncBackend


@contextmanager
def _map_httpcore_exceptions() -> Iterator[None]:
    try:
        yield
    except httpcore.ConnectTimeout as exc:
        raise httpx.ConnectTimeout(str(exc)) from exc
    except httpcore.ReadTimeout as exc:
        raise httpx.ReadTimeout(str(exc)) from exc
    except httpcore.WriteTimeout as exc:
        raise httpx.WriteTimeout(str(exc)) from exc
    except httpcore.PoolTimeout as exc:
        raise httpx.PoolTimeout(str(exc)) from exc
    except httpcore.TimeoutException as exc:
        raise httpx.TimeoutException(str(exc)) from exc
    except httpcore.ConnectError as exc:
        raise httpx.ConnectError(str(exc)) from exc
    except httpcore.ReadError as exc:
        raise httpx.ReadError(str(exc)) from exc
    except httpcore.WriteError as exc:
        raise httpx.WriteError(str(exc)) from exc
    except httpcore.RemoteProtocolError as exc:
        raise httpx.RemoteProtocolError(str(exc)) from exc
    except httpcore.LocalProtocolError as exc:
        raise httpx.LocalProtocolError(str(exc)) from exc
    except httpcore.ProxyError as exc:
        raise httpx.ProxyError(str(exc)) from exc
    except httpcore.UnsupportedProtocol as exc:
        raise httpx.UnsupportedProtocol(str(exc)) from exc


class _SyncResponseStream(httpx.SyncByteStream):
    def __init__(self, core_response: httpcore.Response) -> None:
        self._core_response = core_response

    def __iter__(self) -> Iterator[bytes]:
        with _map_httpcore_exceptions():
            yield from self._core_response.iter_stream()

    def close(self) -> None:
        with _map_httpcore_exceptions():
            self._core_response.close()


class _AsyncResponseStream(httpx.AsyncByteStream):
    def __init__(self, core_response: httpcore.Response) -> None:
        self._core_response = core_response

    async def __aiter__(self) -> AsyncIterator[bytes]:
        with _map_httpcore_exceptions():
            async for part in self._core_response.aiter_stream():
                yield part

    async def aclose(self) -> None:
        with _map_httpcore_exceptions():
            await self._core_response.aclose()


def _to_httpcore_request(request: httpx.Request, *, async_mode: bool) -> httpcore.Request:
    url = httpcore.URL(
        scheme=request.url.raw_scheme,
        host=request.url.raw_host,
        port=request.url.port,
        target=request.url.raw_path,
    )
    content: Any = request.stream
    return httpcore.Request(
        method=request.method,
        url=url,
        headers=request.headers.raw,
        content=content,
        extensions=dict(request.extensions),
    )


def _split_proxy_url(proxy: str) -> tuple[str, str, tuple[bytes, bytes] | None]:
    parsed = urlsplit(proxy.strip())
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port is not None else host
    clean_url = urlunsplit((scheme, netloc, "", "", ""))
    auth: tuple[bytes, bytes] | None = None
    if parsed.username is not None or parsed.password is not None:
        auth = (
            unquote(parsed.username or "").encode("utf-8"),
            unquote(parsed.password or "").encode("utf-8"),
        )
    return scheme, clean_url, auth


class PinnedSyncTransport(httpx.BaseTransport):
    """Sync httpx transport using public httpcore.ConnectionPool with SSRFPinnedSyncBackend."""

    def __init__(
        self,
        *,
        issuer: str,
        allow_private_network: bool = False,
        allowed_local_hosts: tuple[str, ...] = (),
        verify: bool = True,
        proxy: str | None = None,
    ) -> None:
        ssl_context = httpx.create_ssl_context(verify=verify, trust_env=False)
        backend = SSRFPinnedSyncBackend(
            issuer=issuer,
            allow_private_network=allow_private_network,
            allowed_local_hosts=allowed_local_hosts,
        )
        if proxy is not None:
            scheme, clean_proxy, proxy_auth = _split_proxy_url(proxy)
            if scheme in {"socks5", "socks5h"}:
                self._pool: httpcore.ConnectionPool | httpcore.HTTPProxy | httpcore.SOCKSProxy = (
                    httpcore.SOCKSProxy(
                        proxy_url=clean_proxy,
                        proxy_auth=proxy_auth,
                        ssl_context=ssl_context,
                        network_backend=backend,
                    )
                )
            else:
                self._pool = httpcore.HTTPProxy(
                    proxy_url=clean_proxy,
                    proxy_auth=proxy_auth,
                    ssl_context=ssl_context,
                    network_backend=backend,
                )
        else:
            self._pool = httpcore.ConnectionPool(
                ssl_context=ssl_context,
                network_backend=backend,
            )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        core_req = _to_httpcore_request(request, async_mode=False)
        with _map_httpcore_exceptions():
            core_resp = self._pool.handle_request(core_req)
        return httpx.Response(
            status_code=core_resp.status,
            headers=core_resp.headers,
            stream=_SyncResponseStream(core_resp),
            extensions=core_resp.extensions,
        )

    def close(self) -> None:
        self._pool.close()


class PinnedAsyncTransport(httpx.AsyncBaseTransport):
    """Async httpx transport using public httpcore.AsyncConnectionPool with SSRF pinning."""

    def __init__(
        self,
        *,
        issuer: str,
        allow_private_network: bool = False,
        allowed_local_hosts: tuple[str, ...] = (),
        verify: bool = True,
        proxy: str | None = None,
    ) -> None:
        ssl_context = httpx.create_ssl_context(verify=verify, trust_env=False)
        backend = SSRFPinnedAsyncBackend(
            issuer=issuer,
            allow_private_network=allow_private_network,
            allowed_local_hosts=allowed_local_hosts,
        )
        if proxy is not None:
            scheme, clean_proxy, proxy_auth = _split_proxy_url(proxy)
            if scheme in {"socks5", "socks5h"}:
                self._pool: (
                    httpcore.AsyncConnectionPool
                    | httpcore.AsyncHTTPProxy
                    | httpcore.AsyncSOCKSProxy
                ) = httpcore.AsyncSOCKSProxy(
                    proxy_url=clean_proxy,
                    proxy_auth=proxy_auth,
                    ssl_context=ssl_context,
                    network_backend=backend,
                )
            else:
                self._pool = httpcore.AsyncHTTPProxy(
                    proxy_url=clean_proxy,
                    proxy_auth=proxy_auth,
                    ssl_context=ssl_context,
                    network_backend=backend,
                )
        else:
            self._pool = httpcore.AsyncConnectionPool(
                ssl_context=ssl_context,
                network_backend=backend,
            )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        core_req = _to_httpcore_request(request, async_mode=True)
        with _map_httpcore_exceptions():
            core_resp = await self._pool.handle_async_request(core_req)
        return httpx.Response(
            status_code=core_resp.status,
            headers=core_resp.headers,
            stream=_AsyncResponseStream(core_resp),
            extensions=core_resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()
