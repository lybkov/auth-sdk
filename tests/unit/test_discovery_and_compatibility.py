"""Tests for OIDC Discovery (T05), Compatibility (T06), and JWKS/JWT rotation (T21, T22)."""

from __future__ import annotations

import httpx
import pytest

from lybkov_auth import (
    AuthClient,
    CompatibilityError,
    ResponseValidationError,
    check_contract_compatibility,
)
from tests.unit.conftest import (
    TEST_ISSUER,
    KeyRing,
    RouterTransport,
    discovery_payload,
    json_response,
    make_config,
    make_id_token,
)


def test_discovery_and_compatibility_t05_t06(keyring: KeyRing) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return json_response(200, discovery_payload())
        if request.url.path == "/oauth/jwks":
            return json_response(200, keyring.jwks())
        return json_response(404, {"error": "not_found"})

    with AuthClient(make_config(), transport=RouterTransport(handler)) as auth:
        report = auth.initialize()
        assert report.status == "full"
        assert report.auth_api_version == "v1"
        assert report.integration_contract_version == "1.4"
        assert report.diagnostics_supported is True


def test_compatibility_variants_t06() -> None:
    full = check_contract_compatibility(discovery_payload(), TEST_ISSUER)
    assert full.status == "full"

    partial = check_contract_compatibility(
        discovery_payload(auth_integration_contract_version="1.3"), TEST_ISSUER
    )
    assert partial.status == "partial"

    missing_opt = check_contract_compatibility(
        {k: v for k, v in discovery_payload().items() if k != "auth_diagnostic_contract_version"},
        TEST_ISSUER,
    )
    assert missing_opt.status == "missing_optional"

    unknown = check_contract_compatibility(
        {k: v for k, v in discovery_payload().items() if k != "auth_integration_contract_version"},
        TEST_ISSUER,
    )
    assert unknown.status == "unknown"

    incompatible = check_contract_compatibility(
        discovery_payload(auth_integration_contract_version="2.0"), TEST_ISSUER
    )
    assert incompatible.status == "incompatible"


def test_incompatible_discovery_raises_compatibility_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return json_response(200, discovery_payload(auth_integration_contract_version="2.0"))

    with AuthClient(make_config(), transport=RouterTransport(handler)) as auth:
        with pytest.raises(CompatibilityError):
            auth.initialize()


def test_discovery_rejects_issuer_mismatch_and_ssrf() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return json_response(200, discovery_payload(issuer="https://evil.example.com"))

    with AuthClient(make_config(), transport=RouterTransport(handler)) as auth:
        with pytest.raises(ResponseValidationError):
            auth.discovery.get_discovery()


def test_jwks_verification_and_key_rotation_t21_t22(keyring: KeyRing) -> None:
    jwks_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal jwks_calls
        if request.url.path == "/.well-known/openid-configuration":
            return json_response(200, discovery_payload())
        if request.url.path == "/oauth/jwks":
            jwks_calls += 1
            return json_response(200, keyring.jwks())
        return json_response(404, {})

    with AuthClient(make_config(), transport=RouterTransport(handler)) as auth:
        tok1 = make_id_token(keyring, kid="key-1")
        _, claims1 = auth.discovery.verify_jwt(tok1)
        assert claims1["sub"] == "550e8400-e29b-41d4-a716-446655440000"
        assert jwks_calls == 1

        # Rotate JWKS key on Auth
        new_kid = keyring.add_key("key-2")
        tok2 = make_id_token(keyring, kid=new_kid)
        _, claims2 = auth.discovery.verify_jwt(tok2)
        assert claims2["sub"] == "550e8400-e29b-41d4-a716-446655440000"
        assert jwks_calls == 2
