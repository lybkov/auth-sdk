"""Django REST Framework adapter for lybkov-auth (lazy exports for DRF settings safety)."""

from __future__ import annotations

from typing import Any

from ..._optional import require_optional

require_optional("rest_framework", "drf")

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "AuthAuthentication": (".authentication", "AuthAuthentication"),
    "AuthPrincipal": (".authentication", "AuthPrincipal"),
    "AuthUnavailableAPIException": (".authentication", "AuthUnavailableAPIException"),
    "HasAuthPermission": (".permissions", "HasAuthPermission"),
    "HasAuthRole": (".permissions", "HasAuthRole"),
    "IsAuthAuthenticated": (".permissions", "IsAuthAuthenticated"),
    "auth_exception_handler": (".exceptions", "auth_exception_handler"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib

    module = importlib.import_module(target[0], __name__)
    return getattr(module, target[1])


__all__ = list(_LAZY_EXPORTS.keys())
