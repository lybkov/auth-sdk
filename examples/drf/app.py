"""Minimal runnable Django REST Framework ViewSet example with lybkov-auth 0.2.0."""

from __future__ import annotations

from typing import Any

from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.viewsets import ViewSet

from lybkov_auth.adapters.drf import (
    AuthAuthentication,
    HasAuthPermission,
    IsAuthAuthenticated,
)


class ProfileAPIView(APIView):
    authentication_classes = [AuthAuthentication]
    permission_classes = [IsAuthAuthenticated]

    def get(self, request: Any) -> Response:
        return Response({"subject": request.user.subject, "issuer": request.user.issuer})


class ItemsViewSet(ViewSet):
    authentication_classes = [AuthAuthentication]
    permission_classes = [IsAuthAuthenticated, HasAuthPermission]
    auth_permissions_by_action = {
        "list": "items.read",
        "retrieve": "items.read",
        "create": "items.write",
        "destroy": "items.delete",
    }

    def list(self, request: Any) -> Response:
        return Response({"items": [], "subject": request.user.subject})

    def create(self, request: Any) -> Response:
        return Response({"created": True, "subject": request.user.subject}, status=201)
