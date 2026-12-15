"""DRF exception handler mapping AuthError to 401/403/503 without leaking secrets."""

from __future__ import annotations

from typing import Any

from rest_framework.response import Response
from rest_framework.views import exception_handler as drf_default_exception_handler

from ...exceptions import AuthError
from .._bff import error_payload, error_to_http_status


def auth_exception_handler(exc: Exception, context: dict[str, Any]) -> Response | None:
    if isinstance(exc, AuthError):
        return Response(error_payload(exc), status=error_to_http_status(exc))
    return drf_default_exception_handler(exc, context)
