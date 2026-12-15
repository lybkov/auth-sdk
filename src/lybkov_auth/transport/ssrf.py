"""SSRF protection and outbound URL validation."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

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


def validate_outbound_url(
    url: str,
    *,
    issuer: str,
    allow_private_network: bool = False,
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

    local_context = is_local_url(issuer) and is_local_url(url)
    if scheme != "https" and not local_context:
        raise ResponseValidationError(f"{context} must use HTTPS")

    if not allow_private_network and not local_context:
        # Check literal IP first
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            if is_blocked_ip(host):
                raise ResponseValidationError(f"{context} resolves to a blocked IP range")

        if resolve_dns:
            try:
                infos = socket.getaddrinfo(host, parsed.port or (443 if scheme == "https" else 80))
            except socket.gaierror:
                raise ResponseValidationError(f"{context} hostname resolution failed") from None
            for info in infos:
                resolved_ip = str(info[4][0])
                if is_blocked_ip(resolved_ip):
                    raise ResponseValidationError(f"{context} resolves to a blocked IP range")

    return url
