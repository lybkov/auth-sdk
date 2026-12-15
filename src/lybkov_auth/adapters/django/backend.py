"""Django Authentication Backend mapping external (issuer, sub) strictly to local users."""

from __future__ import annotations

from typing import Any

from django.contrib.auth import get_user_model
from django.contrib.auth.backends import BaseBackend

from ...models.user import UserContext
from .models import AuthUserIdentity


class AuthBackend(BaseBackend):
    """Maps Auth (issuer, sub) to local AUTH_USER_MODEL.

    Never auto-links accounts by email and never sets is_superuser/is_staff
    from application roles (including 'owner').
    """

    def authenticate(
        self,
        request: Any,
        *,
        auth_user: UserContext | None = None,
        **kwargs: Any,
    ) -> Any:
        if auth_user is None or not auth_user.issuer or not auth_user.subject:
            return None
        identity = (
            AuthUserIdentity.objects.select_related("user")
            .filter(issuer=auth_user.issuer, subject=auth_user.subject)
            .first()
        )
        if identity is not None:
            return identity.user

        UserModel = get_user_model()
        username_field = getattr(UserModel, "USERNAME_FIELD", "username")
        # Unique deterministic local username derived from sub, never merged by email
        base_username = f"auth_{auth_user.subject.replace('-', '')[:24]}"
        user = UserModel(**{username_field: base_username})
        if hasattr(user, "set_unusable_password"):
            user.set_unusable_password()
        if hasattr(user, "email") and auth_user.email:
            user.email = auth_user.email
        if hasattr(user, "first_name") and auth_user.name:
            user.first_name = auth_user.name[:30]
        user.save()
        AuthUserIdentity.objects.create(
            issuer=auth_user.issuer,
            subject=auth_user.subject,
            user=user,
        )
        return user

    def get_user(self, user_id: Any) -> Any:
        UserModel = get_user_model()
        try:
            return UserModel.objects.get(pk=user_id)
        except UserModel.DoesNotExist:
            return None
