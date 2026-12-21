"""Tests for public BFF contract exports and version consistency (R20.2 F110, F116)."""

from __future__ import annotations

import lybkov_auth
from lybkov_auth import (
    AuthConfig,
    AuthenticationError,
    PermissionDeniedError,
    __version__,
    error_payload,
    error_to_http_status,
    validate_prompt,
    validate_return_url,
)


def test_public_bff_exports() -> None:
    for symbol in (
        "error_payload",
        "error_to_http_status",
        "validate_prompt",
        "validate_return_url",
    ):
        assert symbol in lybkov_auth.__all__

    assert validate_prompt("login") == "login"
    assert validate_prompt("invalid_prompt") is None

    cfg = AuthConfig(application_url="https://app.example.test")
    assert validate_return_url("/dashboard", cfg) == "/dashboard"
    assert validate_return_url("https://evil.example.test/phish", cfg) == "/"

    auth_err = AuthenticationError("unauthenticated")
    assert error_to_http_status(auth_err) == 401
    assert error_payload(auth_err)["error"]["code"] == auth_err.code

    perm_err = PermissionDeniedError("forbidden")
    assert error_to_http_status(perm_err) == 403


def test_version_and_user_agent_consistency() -> None:
    assert __version__ == "0.5.4"
    assert AuthConfig().user_agent == "lybkov-auth/0.5.4"
