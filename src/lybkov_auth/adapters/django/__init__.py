"""Django adapter for lybkov-auth (lazy exports for Django app-registry safety)."""

from __future__ import annotations

from typing import Any

from ..._optional import require_optional

require_optional("django", "django")

default_app_config = "lybkov_auth.adapters.django.apps.LybkovAuthConfig"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "AuthBackend": (".backend", "AuthBackend"),
    "AuthMiddleware": (".middleware", "AuthMiddleware"),
    "AuthRequiredMixin": (".decorators", "AuthRequiredMixin"),
    "auth_required": (".decorators", "auth_required"),
    "permission_required": (".decorators", "permission_required"),
    "role_required": (".decorators", "role_required"),
    "get_django_async_auth": (".client", "get_django_async_auth"),
    "get_django_auth": (".client", "get_django_auth"),
    "get_django_config": (".client", "get_django_config"),
    "reset_django_auth": (".client", "reset_django_auth"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib

    module = importlib.import_module(target[0], __name__)
    return getattr(module, target[1])


__all__ = list(_LAZY_EXPORTS.keys())
