"""DRF Permission classes for lybkov-auth."""

from __future__ import annotations

from typing import Any

from rest_framework.permissions import BasePermission

from .authentication import AuthPrincipal


def _extract_principal(request: Any) -> AuthPrincipal | None:
    user = getattr(request, "user", None)
    return user if isinstance(user, AuthPrincipal) else None


class IsAuthAuthenticated(BasePermission):
    """Require a validated AuthPrincipal on request.user."""

    def has_permission(self, request: Any, view: Any) -> bool:
        return _extract_principal(request) is not None


class HasAuthPermission(BasePermission):
    """Check view.auth_permission or view.auth_permissions_by_action[view.action]."""

    def has_permission(self, request: Any, view: Any) -> bool:
        principal = _extract_principal(request)
        if principal is None:
            return False

        action = getattr(view, "action", None)
        by_action = getattr(view, "auth_permissions_by_action", None)
        required: str | tuple[str, ...] | list[str] | None = None
        if isinstance(by_action, dict) and action in by_action:
            required = by_action[action]
        else:
            required = getattr(view, "auth_permission", None)

        if not required:
            return True
        if isinstance(required, str):
            return principal.has_permission(required)
        return principal.has_all_permissions(*required)


class HasAuthRole(BasePermission):
    """Check view.auth_role or view.auth_roles."""

    def has_permission(self, request: Any, view: Any) -> bool:
        principal = _extract_principal(request)
        if principal is None:
            return False
        role = getattr(view, "auth_role", None)
        roles = getattr(view, "auth_roles", None)
        allowed: tuple[str, ...] = ()
        if isinstance(role, str) and role:
            allowed = (role,)
        elif isinstance(roles, (tuple, list)):
            allowed = tuple(str(r) for r in roles)
        if not allowed:
            return True
        return any(principal.has_role(r) for r in allowed)
