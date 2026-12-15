"""Diagnostic Contract 1.0 service."""

from .service import (
    MIN_REPORT_INTERVAL_SECONDS,
    SDK_NAME,
    SDK_VERSION,
    AsyncDiagnosticsService,
    DiagnosticsService,
)

__all__ = [
    "MIN_REPORT_INTERVAL_SECONDS",
    "SDK_NAME",
    "SDK_VERSION",
    "AsyncDiagnosticsService",
    "DiagnosticsService",
]
