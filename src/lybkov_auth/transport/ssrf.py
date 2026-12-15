"""SSRF protection, DNS-rebinding prevention, and IP-pinned network backends."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

import httpcore
from httpcore._backends.auto import AutoBackend

from ..config import is_local_url
from ..exceptions import ResponseValidationError

_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")


def is_blocked_ip(ip_str: str) -> bool:
    """Return True if the IP is private, loopback, link-local, CGNAT, or reserved."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET:
        return True
    return False


def _is_host_allowed(
    host: str,
    *,
    issuer: str,
    allow_private_network: bool,
    allowed_local_hosts: tuple[str, ...],
) -> bool:
    normalized = host.lower()
    if allow_private_network:
        return True
    if normalized in {h.lower() for h in allowed_local_hosts}:
        return True
    issuer_host = (urlsplit(issuer).hostname or "").lower()
    if is_local_url(issuer) and normalized == issuer_host:
        return True
    return False


def _extract_validated_ips(
    infos: list[Any],
    *,
    host: str,
    allow_private: bool,
    context: str,
) -> list[str]:
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        raw_ip = str(info[4][0])
        # Strip IPv6 zone index if present
        clean_ip = raw_ip.split("%", 1)[0]
        if not allow_private and is_blocked_ip(clean_ip):
            raise ResponseValidationError(
                f"{context} hostname {host!r} resolved to a blocked IP range"
            )
        if clean_ip not in seen:
            seen.add(clean_ip)
            ips.append(clean_ip)
    if not ips:
        raise ResponseValidationError(f"{context} hostname {host!r} resolved to no addresses")
    return ips


def resolve_and_validate_host(
    host: str,
    port: int,
    *,
    issuer: str,
    allow_private_network: bool = False,
    allowed_local_hosts: tuple[str, ...] = (),
    context: str = "URL",
) -> list[str]:
    """Synchronously resolve DNS once and validate all returned IPv4/IPv6 addresses."""
    allow_private = _is_host_allowed(
        host,
        issuer=issuer,
        allow_private_network=allow_private_network,
        allowed_local_hosts=allowed_local_hosts,
    )
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if not allow_private and is_blocked_ip(host):
            raise ResponseValidationError(f"{context} resolves to a blocked IP range")
        return [host]

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise ResponseValidationError(f"{context} hostname resolution failed") from None
    return _extract_validated_ips(infos, host=host, allow_private=allow_private, context=context)


async def async_resolve_and_validate_host(
    host: str,
    port: int,
    *,
    issuer: str,
    allow_private_network: bool = False,
    allowed_local_hosts: tuple[str, ...] = (),
    timeout: float = 2.0,
    context: str = "URL",
) -> list[str]:
    """Asynchronously resolve DNS via loop.getaddrinfo and validate all IPv4/IPv6 addresses."""
    allow_private = _is_host_allowed(
        host,
        issuer=issuer,
        allow_private_network=allow_private_network,
        allowed_local_hosts=allowed_local_hosts,
    )
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if not allow_private and is_blocked_ip(host):
            raise ResponseValidationError(f"{context} resolves to a blocked IP range")
        return [host]

    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, port, type=socket.SOCK_STREAM),
            timeout=timeout,
        )
    except TimeoutError:
        raise ResponseValidationError(f"{context} hostname resolution timed out") from None
    except socket.gaierror:
        raise ResponseValidationError(f"{context} hostname resolution failed") from None
    return _extract_validated_ips(infos, host=host, allow_private=allow_private, context=context)


def validate_outbound_url(
    url: str,
    *,
    issuer: str,
    allow_private_network: bool = False,
    allowed_local_hosts: tuple[str, ...] = (),
    resolve_dns: bool = False,
    context: str = "URL",
) -> str:
    """Validate that an outbound URL is safe from SSRF and protocol downgrade."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme not in {"http", "https"} or not host:
        raise ResponseValidationError(f"{context} must be an absolute http(s) URL")
    if parsed.username or parsed.password or parsed.fragment:
        raise ResponseValidationError(f"{context} contains unsafe URL components")

    local_context = (is_local_url(issuer) and is_local_url(url)) or (
        host in {h.lower() for h in allowed_local_hosts}
    )
    if scheme != "https" and not local_context:
        raise ResponseValidationError(f"{context} must use HTTPS")

    if not allow_private_network and not local_context:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            if is_blocked_ip(host):
                raise ResponseValidationError(f"{context} resolves to a blocked IP range")

        if resolve_dns:
            port = parsed.port or (443 if scheme == "https" else 80)
            resolve_and_validate_host(
                host,
                port,
                issuer=issuer,
                allow_private_network=allow_private_network,
                allowed_local_hosts=allowed_local_hosts,
                context=context,
            )

    return url


class SSRFPinnedSyncBackend(httpcore.SyncBackend):
    """Sync network backend that validates DNS once and connects directly to the pinned IP."""

    def __init__(
        self,
        *,
        issuer: str,
        allow_private_network: bool = False,
        allowed_local_hosts: tuple[str, ...] = (),
    ) -> None:
        super().__init__()
        self._issuer = issuer
        self._allow_private_network = allow_private_network
        self._allowed_local_hosts = allowed_local_hosts

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        ips = resolve_and_validate_host(
            host,
            port,
            issuer=self._issuer,
            allow_private_network=self._allow_private_network,
            allowed_local_hosts=self._allowed_local_hosts,
            context="Outbound connection",
        )
        last_exc: Exception | None = None
        for ip in ips:
            try:
                return super().connect_tcp(
                    ip,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:
                last_exc = exc
        assert last_exc is not None
        raise last_exc


class SSRFPinnedAsyncBackend(httpcore.AsyncNetworkBackend):
    """Async network backend that validates DNS non-blockingly and connects to the pinned IP."""

    def __init__(
        self,
        *,
        issuer: str,
        allow_private_network: bool = False,
        allowed_local_hosts: tuple[str, ...] = (),
        delegate: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        self._issuer = issuer
        self._allow_private_network = allow_private_network
        self._allowed_local_hosts = allowed_local_hosts
        self._delegate = delegate or AutoBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        ips = await async_resolve_and_validate_host(
            host,
            port,
            issuer=self._issuer,
            allow_private_network=self._allow_private_network,
            allowed_local_hosts=self._allowed_local_hosts,
            timeout=timeout if timeout is not None else 2.0,
            context="Outbound connection",
        )
        last_exc: Exception | None = None
        for ip in ips:
            try:
                return await self._delegate.connect_tcp(
                    ip,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:
                last_exc = exc
        assert last_exc is not None
        raise last_exc

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise ResponseValidationError("Unix sockets are forbidden for outbound Auth requests")

    async def sleep(self, seconds: float) -> None:
        await self._delegate.sleep(seconds)
