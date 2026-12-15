"""Minimal runnable Django views and URLConf example with lybkov-auth 0.2.0."""

from __future__ import annotations

from typing import Any

from django.http import JsonResponse
from django.urls import include, path

from lybkov_auth.adapters.django import auth_required, permission_required, role_required


def health_view(request: Any) -> JsonResponse:
    return JsonResponse({"status": "ok"})


@auth_required
def profile_view(request: Any) -> JsonResponse:
    user = request.auth_user
    return JsonResponse({"subject": user.subject, "issuer": user.issuer})


@permission_required("items.read")
def items_view(request: Any) -> JsonResponse:
    return JsonResponse({"items": [], "subject": request.auth_user.subject})


@role_required("administrator")
def admin_view(request: Any) -> JsonResponse:
    return JsonResponse({"admin": True, "subject": request.auth_user.subject})


urlpatterns = [
    path("health", health_view),
    path("api/profile", profile_view),
    path("api/items", items_view),
    path("api/admin", admin_view),
    path("auth/", include("lybkov_auth.adapters.django.urls")),
]
