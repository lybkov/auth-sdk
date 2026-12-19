"""Tests for auto-registration, App Requests, Connect Intent, recovery & rotation (T07-T16)."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from joserfc import jwk, jwt

from lybkov_auth import (
    AuthClient,
    AuthUnavailableError,
    FileCredentialsStore,
    InMemoryLock,
    RegistrationError,
    RegistrationPendingError,
    RegistrationState,
)
from lybkov_auth.credentials import generate_instance_keypair
from tests.unit.conftest import (
    TEST_ISSUER,
    RouterTransport,
    discovery_payload,
    json_response,
    make_config,
)


def test_registration_intent_approval_exchange_and_restart_t07_t08_t10_t12(tmp_path: Path) -> None:
    store_path = tmp_path / "creds.json"
    state_map = {"status": "pending", "calls": 0}
    registered_pub: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return json_response(200, discovery_payload())
        if request.url.path == "/api/v1/applications/register-requests/intents/challenges":
            return json_response(
                201,
                {
                    "challenge_id": "chal-1",
                    "app_id": "example",
                    "domain": "app.example.test",
                    "method": "well_known",
                    "challenge_token": "tok-abc",
                },
            )
        if (
            request.url.path
            == "/api/v1/applications/register-requests/intents/challenges/chal-1/verify"
        ):
            return json_response(
                200,
                {
                    "challenge_id": "chal-1",
                    "app_id": "example",
                    "domain": "app.example.test",
                    "method": "well_known",
                    "verified_at": "2026-12-15T00:00:00Z",
                },
            )
        if request.url.path == "/api/v1/applications/register-requests/intents":
            import json

            body = json.loads(request.content)
            registered_pub.update(body["instance_public_key"])
            pub_key = jwk.OKPKey.import_key(registered_pub)
            decoded = jwt.decode(body["pop_assertion"], pub_key, algorithms=["Ed25519"])
            assert decoded.claims["aud"] == "auth:app-connect-intent"
            assert decoded.claims["op"] == "intent"
            return json_response(
                201,
                {
                    "intent_id": "intent-1",
                    "authorize_url": f"{TEST_ISSUER}/?connect=intent-1",
                },
            )
        if request.url.path == "/api/v1/applications/register-requests/req-1/status":
            state_map["calls"] = int(state_map["calls"]) + 1
            return json_response(
                200,
                {
                    "request_id": "req-1",
                    "app_id": "example",
                    "status": state_map["status"],
                    "oauth_client_id": "oauth-uuid-1",
                    "approved_scopes": ["openid", "profile"],
                },
            )
        if request.url.path == "/api/v1/applications/register-requests/req-1/exchange-credentials":
            return json_response(
                200,
                {
                    "client_id": "example-client-id",
                    "client_secret": "exchanged-secret-xyz",
                    "oauth_client_id": "oauth-uuid-1",
                },
            )
        return json_response(404, {})

    cfg = make_config(
        client_id=None,
        client_secret=None,
        credentials_store=store_path,
        storage_encryption_key=bytes(range(32)),
    )
    with AuthClient(cfg, transport=RouterTransport(handler)) as auth:
        chal = auth.registration.create_intent_challenge("example", "app.example.test")
        assert chal.challenge_id == "chal-1"
        verified = auth.registration.verify_intent_challenge("chal-1")
        assert verified.verified_at is not None
        intent = auth.registration.prepare_connect_intent()
        assert intent.authorize_url.endswith("connect=intent-1")

        # Simulate pending -> approved
        state_map["status"] = "approved"
        req = auth.registration.wait_for_approval("req-1", timeout=5.0, poll_interval=0.01)
        assert req.status == "approved"
        assert auth.config.client_id == "example-client-id"
        assert auth.config.client_secret is not None
        assert auth.config.client_secret.get_secret_value() == "exchanged-secret-xyz"
        assert (store_path.stat().st_mode & 0o777) == 0o600

    # T12: Restart without re-registration
    with AuthClient(cfg, transport=RouterTransport(handler)) as auth2:
        res = auth2.registration.ensure_registered()
        assert res.status == "approved"
        assert auth2.config.client_id == "example-client-id"
        assert auth2.credentials.verify() is True


def test_rejected_request_raises_without_resubmit_t09(tmp_path: Path) -> None:
    store = FileCredentialsStore(tmp_path / "creds.json", encryption_key=bytes(range(32)))
    priv, _ = generate_instance_keypair()
    store.save(RegistrationState(app_id="example", instance_private_jwk=priv, request_id="req-rej"))

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/applications/register-requests/req-rej/status":
            return json_response(
                200, {"request_id": "req-rej", "app_id": "example", "status": "rejected"}
            )
        return json_response(404, {})

    cfg = make_config(client_id=None, client_secret=None)
    with AuthClient(cfg, credentials_store=store, transport=RouterTransport(handler)) as auth:
        with pytest.raises(RegistrationError) as exc_info:
            auth.registration.ensure_registered()
        assert exc_info.value.code == "registration_rejected"


def test_concurrent_registration_lock_t11() -> None:
    lock = InMemoryLock()
    assert lock.acquire("reg:example", "proc-1", 10.0) is True
    cfg = make_config(client_id=None, client_secret=None)
    with AuthClient(cfg, lock=lock) as auth:
        with pytest.raises(RegistrationPendingError):
            auth.registration.ensure_registered()


def test_credential_recovery_and_rotation_crash_t13_t14_t15_t16(tmp_path: Path) -> None:
    store = FileCredentialsStore(tmp_path / "creds.json", encryption_key=bytes(range(32)))
    priv, pub = generate_instance_keypair()
    store.save(
        RegistrationState(
            app_id="example",
            instance_private_jwk=priv,
            request_id="req-1",
            oauth_client_id="oauth-uuid-1",
            client_id="example-cid",
        )
    )
    server_key = {"pub": dict(pub)}
    outage = {"down": True}

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        if request.url.path == "/api/v1/applications/register-requests/req-1/recover-exchange":
            if outage["down"]:
                return json_response(503, {"error": "unavailable"})
            body = json.loads(request.content)
            # If server already rotated key on previous crash, old key returns 401
            pub_obj = jwk.OKPKey.import_key(server_key["pub"])
            try:
                jwt.decode(body["assertion"], pub_obj, algorithms=["Ed25519"])
            except Exception:
                return json_response(401, {"error": "invalid_pop"})
            if "new_instance_public_key" in body:
                server_key["pub"] = body["new_instance_public_key"]
            return json_response(
                200, {"request_id": "req-1", "exchange_expires_at": "2026-12-15T01:00:00Z"}
            )
        if request.url.path == "/api/v1/applications/register-requests/req-1/exchange-credentials":
            return json_response(
                200,
                {
                    "client_id": "example-cid",
                    "client_secret": "rotated-secret-999",
                    "oauth_client_id": "oauth-uuid-1",
                },
            )
        return json_response(404, {})

    cfg = make_config(client_id=None, client_secret=None)
    # Transient Auth outage preserves local state and does not create new registration
    with AuthClient(cfg, credentials_store=store, transport=RouterTransport(handler)) as auth:
        with pytest.raises(AuthUnavailableError):
            auth.credentials.recover_credentials("req-1", "chal-rec-1", rotate_key=True)
        loaded = store.load()
        assert loaded is not None
        assert loaded.client_id == "example-cid"
        assert loaded.pending_instance_private_jwk  # persisted before send!

    # Simulate crash where server actually promoted new key, then client restarts and recovers
    outage["down"] = False
    loaded = store.load()
    assert loaded is not None
    server_key["pub"] = dict(
        jwk.OKPKey.import_key(loaded.pending_instance_private_jwk).as_dict(private=False)
    )
    with AuthClient(cfg, credentials_store=store, transport=RouterTransport(handler)) as auth2:
        exchanged = auth2.credentials.recover_credentials("req-1", "chal-rec-1")
        assert exchanged.client_secret is not None
        assert exchanged.client_secret.get_secret_value() == "rotated-secret-999"
        final_state = store.load()
        assert final_state is not None
        assert final_state.pending_instance_private_jwk == {}
        assert final_state.previous_instance_private_jwk != {}
