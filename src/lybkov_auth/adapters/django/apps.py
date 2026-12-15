"""Django AppConfig for lybkov-auth."""

from __future__ import annotations

from django.apps import AppConfig


class LybkovAuthConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "lybkov_auth.adapters.django"
    label = "lybkov_auth_django"
    verbose_name = "Lybkov Auth"
