"""Tests for configuration validation, env loading, secret redaction (T61), and SSRF (T62)."""

from __future__ import annotations

import pytest

from lybkov_auth import (
    PRODUCTION_ISSUER,
    AuthConfig,
    AuthError,
    ConfigurationError,
    ResponseValidationError,
    SecretValue,
)
from lybkov_auth.exceptions import error_from_status, redact_secrets
from lybkov_auth.transport import is_blocked_ip, validate_outbound_url


def test_secret_value_redacted_in_repr_and_str() -> None:
    secret = SecretValue("my-top-secret-value-123")
    assert "my-top-secret-value-123" not in repr(secret)
    assert "my-top-secret-value-123" not in str(secret)
    assert secret.get_secret_value() == "my-top-secret-value-123"


def test_config_redacts_secret_and_validates_https() -> None:
    cfg = AuthConfig(
        issuer=PRODUCTION_ISSUER,
        client_id="app-1",
        client_secret=SecretValue("secret-xyz"),
        redirect_uri="https://app.lybkov.ru/callback",
    )
    assert "secret-xyz" not in repr(cfg)
    with pytest.raises(ConfigurationError):
        AuthConfig(issuer="http://auth.lybkov.ru", client_id="app-1")
    with pytest.raises(ConfigurationError):
        AuthConfig(
            issuer=PRODUCTION_ISSUER,
            client_id="app-1",
            client_secret=SecretValue("s"),
            verify_tls=False,
        )
    with pytest.raises(ConfigurationError):
        AuthConfig(
            issuer=PRODUCTION_ISSUER,
            client_id="app-1",
            client_secret=SecretValue("s"),
            access_timeout=2.0,  # exceeds 1.5s fail-closed limit
        )


def test_config_from_env() -> None:
    env = {
        "LYBKOV_AUTH_ISSUER": "https://auth.lybkov.ru",
        "LYBKOV_AUTH_APPLICATION_SLUG": "demo",
        "LYBKOV_AUTH_APPLICATION_NAME": "Demo",
        "LYBKOV_AUTH_APPLICATION_URL": "https://demo.lybkov.ru",
        "LYBKOV_AUTH_CLIENT_ID": "cid-1",
        "LYBKOV_AUTH_CLIENT_SECRET": "csec-1",
        "LYBKOV_AUTH_REDIRECT_URI": "https://demo.lybkov.ru/cb",
        "LYBKOV_AUTH_SCOPES": "openid profile email",
        "LYBKOV_AUTH_ACCESS_MODE": "owner_only",
        "LYBKOV_AUTH_DIAGNOSTICS_ENABLED": "false",
    }
    cfg = AuthConfig.from_env(environ=env)
    assert cfg.application_slug == "demo"
    assert cfg.access_mode == "owner_only"
    assert cfg.diagnostics_enabled is False
    assert cfg.client_secret is not None
    assert cfg.client_secret.get_secret_value() == "csec-1"


def test_exception_redaction_and_no_body_leak_t61() -> None:
    raw = "Failed with Bearer eyJhbGciOi.abc.def and client_secret=topsecret123"
    cleaned = redact_secrets(raw)
    assert "eyJhbGciOi" not in cleaned
    assert "topsecret123" not in cleaned
    assert "synthetic_pat" not in redact_secrets("apat_v1_synthetic_pat")
    assert "synthetic-verifier" not in redact_secrets('{"code_verifier":"synthetic-verifier"}')

    err = AuthError(raw, code="test_err", correlation_id="req-99")
    assert "topsecret123" not in str(err)
    assert err.correlation_id == "req-99"

    http_err = error_from_status(503, {"error": {"code": "db_down"}, "secret": "leak"})
    assert "leak" not in str(http_err)
    assert http_err.code == "db_down"


def test_ssrf_protection_t62() -> None:
    for ip in (
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
    ):
        assert is_blocked_ip(ip) is True
    assert is_blocked_ip("93.184.216.34") is False

    with pytest.raises(ResponseValidationError):
        validate_outbound_url("http://auth.example.test/jwks", issuer="https://auth.example.test")
    with pytest.raises(ResponseValidationError):
        validate_outbound_url(
            "https://169.254.169.254/latest/meta-data", issuer="https://auth.example.test"
        )
    with pytest.raises(ResponseValidationError):
        validate_outbound_url("https://127.0.0.1/oauth/jwks", issuer="https://auth.example.test")
    # Local dev allows localhost
    assert (
        validate_outbound_url("http://127.0.0.1:8000/oauth/jwks", issuer="http://127.0.0.1:8000")
        == "http://127.0.0.1:8000/oauth/jwks"
    )
