"""Unit tests for R06.0.3.1 Registration Recovery 1.1 (T01-T22, T24)."""

from __future__ import annotations

import asyncio
import json
import logging
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import httpx
import pytest
from joserfc import jwk, jwt

from lybkov_auth import (
    AsyncAuthClient,
    AuthClient,
    AuthConfig,
    AuthUnavailableError,
    FileCredentialsStore,
    RegistrationError,
)
from lybkov_auth.storage.sqlite import SQLiteStorage


def _cfg(**overrides: Any) -> AuthConfig:
    base: dict[str, Any] = {
        "issuer": "https://auth.lybkov.ru",
        "application_slug": "foundation-r06-31",
        "application_name": "Foundation R06.3.1",
        "application_url": "https://foundation.example",
        "redirect_uri": "https://foundation.example/auth/callback",
        "diagnostics_enabled": False,
    }
    base.update(overrides)
    return AuthConfig(**base)


def test_t01_to_t06_t18_t20_t21_t22_t24_auto_recovery_1_1_sync_and_async(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO)
    req_id = "req-33333333-3333-3333-3333-333333333333"
    cid = "cid-44444444-4444-4444-4444-444444444444"

    async def run_async() -> None:
        auto_rec_calls = 0
        fail_first_auto_rec = True

        async def server(request: httpx.Request) -> httpx.Response:
            nonlocal auto_rec_calls
            path = request.url.path
            if path == "/.well-known/openid-configuration":
                return httpx.Response(
                    200,
                    json={
                        "issuer": "https://auth.lybkov.ru",
                        "authorization_endpoint": "https://auth.lybkov.ru/oauth/authorize",
                        "token_endpoint": "https://auth.lybkov.ru/oauth/token",
                        "jwks_uri": "https://auth.lybkov.ru/.well-known/jwks.json",
                        "auth_api_version": "v1",
                        "auth_integration_contract_version": "1.6",
                        "auth_registration_recovery_supported": True,
                        "auth_registration_recovery_version": "1.1",
                        "auth_refresh_recovery_contract_version": "1.0",
                        "auth_diagnostic_contract_version": "1.0",
                    },
                )
            if path.endswith("/register-requests/intents"):
                return httpx.Response(
                    201,
                    json={
                        "intent_id": "intent-11",
                        "authorize_url": "https://auth.lybkov.ru/?connect=intent-11",
                        "expires_at": (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
                    },
                )
            if path.endswith("/register-requests/intents/recovery/credentials"):
                auto_rec_calls += 1
                body = json.loads(request.content.decode())
                decoded = jwt.decode(
                    body["assertion"],
                    jwk.OKPKey.import_key(store.load().public_jwk()),  # type: ignore[union-attr]
                    algorithms=["Ed25519"],
                )
                assert decoded.claims["operation_id"] == body["operation_id"]
                if fail_first_auto_rec and auto_rec_calls == 1:
                    raise httpx.ReadTimeout("lost recovery/credentials response", request=request)
                return httpx.Response(
                    200,
                    json={
                        "client_id": "pub-11",
                        "client_secret": "synthetic-auto-recovered-secret-11",
                    },
                )
            if path.endswith("/register-requests/intents/recovery"):
                body = json.loads(request.content.decode())
                return httpx.Response(
                    200,
                    json={
                        "operation_id": body["operation_id"],
                        "intent_id": "intent-11",
                        "request_id": req_id,
                        "status": "credentials_issued",
                        "expires_at": (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
                        "request_hash": "0" * 64,
                        "authorize_url": None,
                        "auto_recovery_available": True,
                    },
                )
            if path.endswith(f"/register-requests/{req_id}/status"):
                return httpx.Response(
                    200,
                    json={
                        "request_id": req_id,
                        "app_id": "foundation-r06-31",
                        "status": "approved",
                        "request_type": "registration",
                        "oauth_client_id": cid,
                        "approved_scopes": ["openid", "profile"],
                        "approved_permissions": [],
                    },
                )
            raise AssertionError(f"Unexpected path: {path}")

        with TemporaryDirectory() as d:
            store = FileCredentialsStore(Path(d) / "creds.json", encryption_key=bytes(range(32)))
            c1 = AsyncAuthClient(
                _cfg(), credentials_store=store, transport=httpx.MockTransport(server)
            )
            try:
                rep = await c1.initialize()
                assert rep.registration_recovery_supported is True
                assert rep.registration_recovery_version == "1.1"
                await c1.registration.prepare_connect_intent(verification_method="admin_manual")
                # T05: lost recovery/credentials response -> AuthUnavailableError
                with pytest.raises(AuthUnavailableError):
                    await c1.registration.ensure_registered()
                assert auto_rec_calls == 1
            finally:
                await c1.aclose()

            # T06: restart SDK -> automatically recovers credentials without owner session
            fail_first_auto_rec = False
            c2 = AsyncAuthClient(
                _cfg(), credentials_store=store, transport=httpx.MockTransport(server)
            )
            try:
                await c2.initialize()
                conn = await c2.registration.ensure_registered()
                assert conn.request_id == req_id
                assert c2.config.client_id == "pub-11"
                assert c2.config.client_secret is not None
                assert (
                    c2.config.client_secret.get_secret_value()
                    == "synthetic-auto-recovered-secret-11"
                )
                assert auto_rec_calls == 2
                diag = c2.diagnostics.well_known_payload()
                assert diag["integration_contract_version"] == "1.6"
                assert diag["registration_recovery_contract_version"] == "1.1"
                assert diag["capabilities"]["registration_recovery"] is True
                assert "synthetic-auto-recovered-secret-11" not in caplog.text
            finally:
                await c2.aclose()

    asyncio.run(run_async())


def test_t07_t11_t12_t13_t14_t16_t17_error_states_and_storage_failure() -> None:
    req_id = "req-55555555-5555-5555-5555-555555555555"
    cid = "cid-66666666-6666-6666-6666-666666666666"

    for status_code, err_code in (
        (409, "credentials_already_active"),
        (410, "recovery_window_expired"),
        (429, "recovery_limit_exceeded"),
        (403, "access_revoked"),
        (403, "invalid_instance_assertion"),
    ):
        calls = 0

        def err_server(
            request: httpx.Request, sc: int = status_code, ec: str = err_code
        ) -> httpx.Response:
            nonlocal calls
            path = request.url.path
            if path.endswith("/register-requests/intents"):
                return httpx.Response(
                    201,
                    json={
                        "intent_id": "intent-err",
                        "authorize_url": "https://auth.lybkov.ru/?connect=intent-err",
                        "expires_at": (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
                    },
                )
            if path.endswith("/register-requests/intents/recovery/credentials"):
                calls += 1
                return httpx.Response(sc, json={"error": ec})
            if path.endswith("/register-requests/intents/recovery"):
                body = json.loads(request.content.decode())
                return httpx.Response(
                    200,
                    json={
                        "operation_id": body["operation_id"],
                        "intent_id": "intent-err",
                        "request_id": req_id,
                        "status": "credentials_issued",
                        "expires_at": (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
                        "request_hash": "0" * 64,
                        "authorize_url": None,
                        "auto_recovery_available": (calls == 0),
                    },
                )
            if path.endswith(f"/register-requests/{req_id}/status"):
                return httpx.Response(
                    200,
                    json={
                        "request_id": req_id,
                        "app_id": "foundation-r06-31",
                        "status": "approved",
                        "request_type": "registration",
                        "oauth_client_id": cid,
                    },
                )
            raise AssertionError(f"Unexpected path: {path}")

        with TemporaryDirectory() as d:
            store = FileCredentialsStore(Path(d) / "creds.json", encryption_key=bytes(range(32)))
            client = AuthClient(
                _cfg(), credentials_store=store, transport=httpx.MockTransport(err_server)
            )
            try:
                client.registration.prepare_connect_intent(verification_method="admin_manual")
                with pytest.raises(RegistrationError if status_code != 429 else Exception) as exc:
                    client.registration.ensure_registered()
                assert getattr(exc.value, "code", None) == err_code
                assert calls == 1

                # Subsequent call does NOT waste another network call
                with pytest.raises(RegistrationError) as second:
                    client.registration.ensure_registered()
                assert second.value.code == err_code
                assert calls == 1

                diag = client.diagnostics.well_known_payload()["registration_diagnostics"]
                assert diag["auto_recovery_available"] is False
                assert diag["auto_recovery_reason"] == err_code
                assert diag["last_error_code"] == err_code
            finally:
                client.close()

    # T07: Storage save failure preserves operation_id & instance key for next restart
    def ok_server(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/register-requests/intents"):
            return httpx.Response(
                201,
                json={
                    "intent_id": "intent-save",
                    "authorize_url": "https://auth.lybkov.ru/?connect=intent-save",
                    "expires_at": (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
                },
            )
        if path.endswith("/register-requests/intents/recovery"):
            body = json.loads(request.content.decode())
            return httpx.Response(
                200,
                json={
                    "operation_id": body["operation_id"],
                    "intent_id": "intent-save",
                    "request_id": req_id,
                    "status": "credentials_issued",
                    "expires_at": (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
                    "request_hash": "0" * 64,
                    "authorize_url": None,
                    "auto_recovery_available": True,
                },
            )
        if path.endswith(f"/register-requests/{req_id}/status"):
            return httpx.Response(
                200,
                json={
                    "request_id": req_id,
                    "app_id": "foundation-r06-31",
                    "status": "approved",
                    "request_type": "registration",
                    "oauth_client_id": cid,
                },
            )
        if path.endswith("/register-requests/intents/recovery/credentials"):
            return httpx.Response(
                200,
                json={"client_id": "pub-save", "client_secret": "synthetic-save-value"},
            )
        raise AssertionError(f"Unexpected path: {path}")

    with TemporaryDirectory() as d:
        store = FileCredentialsStore(Path(d) / "creds.json", encryption_key=bytes(range(32)))
        c = AuthClient(_cfg(), credentials_store=store, transport=httpx.MockTransport(ok_server))
        try:
            c.registration.prepare_connect_intent(verification_method="admin_manual")
            orig_commit = c.credentials._logic.commit_exchanged

            def fail_once(*_args: Any, **_kwargs: Any) -> Any:
                raise OSError("disk full")

            c.credentials._logic.commit_exchanged = fail_once  # type: ignore[method-assign]
            with pytest.raises(OSError):
                c.registration.ensure_registered()
            st = store.load()
            assert st is not None and st.operation_id is not None and st.client_secret is None

            c.credentials._logic.commit_exchanged = orig_commit  # type: ignore[method-assign]
            conn = c.registration.ensure_registered()
            assert conn.request_id == req_id
            assert c.config.client_id == "pub-save"
        finally:
            c.close()


def test_t08_t09_t10_multiprocess_concurrent_registration_and_crash_recovery() -> None:
    """Real inter-process concurrency using SQLiteStorage + SQLite DistributedLock."""
    worker_code = """
import os, sys, time
from pathlib import Path
from lybkov_auth import PRODUCTION_ISSUER, AuthClient, AuthConfig, RegistrationPendingError
from lybkov_auth.storage.sqlite import SQLiteStorage

db_path = Path(sys.argv[1])
mode = sys.argv[2]
storage = SQLiteStorage(db_path, encryption_key=b"m" * 32)
cfg = AuthConfig(
    issuer=PRODUCTION_ISSUER,
    application_slug="mp-app",
    application_name="MP App",
    application_url="https://mp.example",
    redirect_uri="https://mp.example/cb",
    diagnostics_enabled=False,
)
if mode == "crash_holding_lock":
    assert storage.acquire("reg:mp-app", "dead-worker", 1.0)
    os._exit(1)
c = AuthClient(cfg, credentials_store=storage, lock=storage)
try:
    c.registration.ensure_registered()
except RegistrationPendingError as exc:
    print(exc.code)
finally:
    c.close()
"""
    with TemporaryDirectory() as d:
        db_path = Path(d) / "shared.db"
        script = Path(d) / "worker.py"
        script.write_text(worker_code)

        # T10: Worker 1 crashes while holding distributed lock (TTL=1s)
        crash_proc = subprocess.run(  # noqa: S603
            [sys.executable, str(script), str(db_path), "crash_holding_lock"],
            check=False,
        )
        assert crash_proc.returncode == 1

        # Wait for expired lease, then launch two concurrent processes
        import time

        time.sleep(1.1)
        p1 = subprocess.Popen(  # noqa: S603
            [sys.executable, str(script), str(db_path), "normal"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        p2 = subprocess.Popen(  # noqa: S603
            [sys.executable, str(script), str(db_path), "normal"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        out1, _ = p1.communicate(timeout=10)
        out2, _ = p2.communicate(timeout=10)
        assert p1.returncode == 0 and p2.returncode == 0
        codes = {out1.strip(), out2.strip()}
        assert "registration_required" in codes or "concurrent" in str(codes).lower()

        # Verify single consistent RegistrationState with initialized key and released lock
        st = SQLiteStorage(db_path, encryption_key=b"m" * 32)
        loaded = st.load()
        assert loaded is not None and loaded.app_id == "mp-app" and loaded.instance_private_jwk
        assert st.acquire("reg:mp-app", "verifier", 5.0)
        st.release("reg:mp-app", "verifier")
