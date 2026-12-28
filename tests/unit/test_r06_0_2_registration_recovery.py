"""Unit tests T01-T24 for R06.0.2 Registration Recovery 1.0 (sync & async)."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import httpx
import pytest
from joserfc import jwk, jwt

from lybkov_auth import (
    AsyncAuthClient,
    AsyncInMemoryLock,
    AuthClient,
    AuthConfig,
    AuthUnavailableError,
    FileCredentialsStore,
    InMemoryLock,
    RegistrationError,
    RegistrationPendingError,
    RegistrationState,
    compute_registration_request_hash,
)
from lybkov_auth.storage.sqlalchemy import AsyncSQLAlchemyStorage, SQLAlchemyStorage
from lybkov_auth.storage.sqlite import SQLiteStorage


def _cfg(**overrides: Any) -> AuthConfig:
    base: dict[str, Any] = {
        "issuer": "https://auth.lybkov.ru",
        "application_slug": "foundation-r06-probe",
        "application_name": "Foundation R06 Probe",
        "application_url": "https://foundation.example",
        "redirect_uri": "https://foundation.example/auth/callback",
        "diagnostics_enabled": False,
    }
    base.update(overrides)
    return AuthConfig(**base)


def test_t01_t03_t04_t05_t14_t20_t24_lost_intent_response_and_restart() -> None:
    async def run() -> None:
        intent_posts = 0
        fail_intents = True
        recovery_posts = 0
        seen_op_id: str | None = None
        seen_req_hash: str | None = None
        seen_jwk: dict[str, Any] | None = None

        async def server(request: httpx.Request) -> httpx.Response:
            nonlocal intent_posts, recovery_posts, seen_op_id, seen_req_hash, seen_jwk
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
                        "auth_integration_contract_version": "1.5",
                        "auth_registration_recovery_supported": True,
                        "auth_registration_recovery_version": "1.0",
                        "auth_diagnostic_contract_version": "1.0",
                    },
                )
            if path.endswith("/register-requests/intents"):
                intent_posts += 1
                body = json.loads(request.content.decode())
                seen_op_id = body["operation_id"]
                seen_jwk = body["instance_public_key"]
                key = jwk.OKPKey.import_key(seen_jwk)
                decoded = jwt.decode(body["pop_assertion"], key, algorithms=["Ed25519"])
                claims = dict(decoded.claims)
                assert claims["aud"] == "auth:app-connect-intent"
                assert claims["op"] == "intent"
                assert claims["operation_id"] == seen_op_id
                expected_hash = compute_registration_request_hash(
                    manifest=body["manifest"],
                    verification_method=body["verification_method"],
                    return_to=body.get("return_to"),
                    state=body.get("state"),
                )
                assert claims["request_hash"] == expected_hash
                seen_req_hash = expected_hash
                if fail_intents:
                    raise httpx.ReadTimeout("synthetic response loss", request=request)
                return httpx.Response(
                    201,
                    json={
                        "intent_id": "durable-intent-1",
                        "authorize_url": "https://auth.lybkov.ru/?connect=durable-intent-1",
                        "expires_at": (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
                    },
                )
            if path.endswith("/register-requests/intents/recovery/credentials"):
                return httpx.Response(404, json={"error": "not_found"})
            if path.endswith("/register-requests/intents/recovery"):
                recovery_posts += 1
                body = json.loads(request.content.decode())
                assert body["operation_id"] == seen_op_id
                assert seen_jwk is not None
                key = jwk.OKPKey.import_key(seen_jwk)
                decoded = jwt.decode(body["assertion"], key, algorithms=["Ed25519"])
                assert decoded.claims["operation_id"] == seen_op_id
                assert decoded.claims["request_hash"] == seen_req_hash
                return httpx.Response(
                    200,
                    json={
                        "operation_id": seen_op_id,
                        "intent_id": "durable-intent-1",
                        "request_id": None,
                        "status": "awaiting_confirmation",
                        "expires_at": (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
                        "request_hash": seen_req_hash,
                        "authorize_url": "https://auth.lybkov.ru/?connect=durable-intent-1",
                    },
                )
            raise AssertionError(f"Unexpected path: {path}")

        with TemporaryDirectory() as directory:
            store = FileCredentialsStore(
                Path(directory) / "credentials.json", encryption_key=bytes(range(32))
            )
            first = AsyncAuthClient(
                _cfg(), credentials_store=store, transport=httpx.MockTransport(server)
            )
            try:
                with pytest.raises(AuthUnavailableError):
                    await first.registration.prepare_connect_intent(
                        verification_method="admin_manual"
                    )
            finally:
                await first.aclose()

            assert intent_posts >= 1
            initial_posts = intent_posts
            fail_intents = False
            persisted = store.load()
            assert persisted is not None
            assert persisted.operation_id is not None and len(persisted.operation_id) == 32
            assert persisted.request_hash == seen_req_hash
            assert persisted.last_error_code == "auth_unavailable"

            restarted = AsyncAuthClient(
                _cfg(), credentials_store=store, transport=httpx.MockTransport(server)
            )
            try:
                report = await restarted.initialize()
                assert report.registration_recovery_supported is True
                assert report.registration_recovery_version == "1.0"

                with pytest.raises(RegistrationPendingError) as pending:
                    await restarted.registration.ensure_registered()
                assert pending.value.code == "registration_awaiting_confirmation"
                assert recovery_posts == 1
                assert intent_posts == initial_posts

                local_status = await restarted.registration.get_registration_status()
                assert local_status.intent_id == "durable-intent-1"
                assert (
                    local_status.authorize_url == "https://auth.lybkov.ru/?connect=durable-intent-1"
                )
                assert local_status.requires_owner_confirmation is True

                intent = await restarted.registration.prepare_connect_intent(
                    verification_method="admin_manual"
                )
                assert intent.intent_id == "durable-intent-1"
                assert intent.operation_id == seen_op_id
                assert intent_posts == initial_posts + 1

                diag = restarted.diagnostics.well_known_payload()
                assert diag["capabilities"]["registration_recovery"] is True
                assert diag["registration_diagnostics"]["stage"] == "awaiting_confirmation"
                assert diag["registration_diagnostics"]["requires_owner_confirmation"] is True
            finally:
                await restarted.aclose()

    asyncio.run(run())


def test_t02_t07_t08_t09_t10_t11_t18_t19_t21_sync_and_credentials_loss_recovery(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    stage = "awaiting_confirmation"
    exchange_calls = 0
    recover_exchange_calls = 0
    req_id = "req-11111111-1111-1111-1111-111111111111"
    client_uuid = "cid-22222222-2222-2222-2222-222222222222"

    def server(request: httpx.Request) -> httpx.Response:
        nonlocal exchange_calls, recover_exchange_calls
        path = request.url.path
        if path.endswith("/register-requests/intents"):
            return httpx.Response(
                201,
                json={
                    "intent_id": "intent-sync-1",
                    "authorize_url": "https://auth.lybkov.ru/?connect=intent-sync-1",
                    "expires_at": (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
                },
            )
        if path.endswith("/register-requests/intents/recovery/credentials"):
            return httpx.Response(404, json={"error": "not_found"})
        if path.endswith("/register-requests/intents/recovery"):
            body = json.loads(request.content.decode())
            return httpx.Response(
                200,
                json={
                    "operation_id": body["operation_id"],
                    "intent_id": "intent-sync-1",
                    "request_id": req_id if stage != "awaiting_confirmation" else None,
                    "status": stage,
                    "expires_at": (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
                    "request_hash": "0" * 64,
                    "authorize_url": (
                        "https://auth.lybkov.ru/?connect=intent-sync-1"
                        if stage == "awaiting_confirmation"
                        else None
                    ),
                },
            )
        if path.endswith(f"/register-requests/{req_id}/status"):
            return httpx.Response(
                200,
                json={
                    "request_id": req_id,
                    "app_id": "foundation-r06-probe",
                    "status": "approved",
                    "request_type": "registration",
                    "oauth_client_id": client_uuid,
                    "approved_scopes": ["openid", "profile"],
                    "approved_permissions": [],
                },
            )
        if path.endswith(f"/register-requests/{req_id}/exchange-credentials"):
            exchange_calls += 1
            if recover_exchange_calls == 0:
                return httpx.Response(409, json={"error": "exchange_token_consumed"})
            return httpx.Response(
                200,
                json={
                    "client_id": "pub-client-1",
                    "client_secret": "synthetic-secret-recovered-value",
                    "oauth_client_id": client_uuid,
                    "client_type": "confidential",
                },
            )
        if path.endswith(f"/register-requests/{req_id}/recover-exchange"):
            recover_exchange_calls += 1
            return httpx.Response(
                200,
                json={
                    "request_id": req_id,
                    "exchange_expires_at": (datetime.now(UTC) + timedelta(minutes=15)).isoformat(),
                },
            )
        raise AssertionError(f"Unexpected path: {path}")

    with TemporaryDirectory() as directory:
        store = FileCredentialsStore(
            Path(directory) / "credentials.json", encryption_key=bytes(range(32))
        )
        client = AuthClient(_cfg(), credentials_store=store, transport=httpx.MockTransport(server))
        try:
            intent = client.registration.prepare_connect_intent(verification_method="admin_manual")
            assert intent.intent_id == "intent-sync-1"

            stage = "credentials_issued"
            with pytest.raises(RegistrationError) as err:
                client.registration.ensure_registered()
            assert err.value.code == "credentials_recovery_required"

            req = client.registration.ensure_registered(recovery_challenge_id="chal-rec-1")
            assert req.request_id == req_id
            assert recover_exchange_calls == 1
            assert exchange_calls == 1
            assert client.config.client_id == "pub-client-1"
            assert client.config.client_secret is not None
            assert (
                client.config.client_secret.get_secret_value() == "synthetic-secret-recovered-value"
            )
            assert "synthetic-secret-recovered-value" not in caplog.text
        finally:
            client.close()


def test_t06_t12_t13_t22_concurrency_terminal_states_and_legacy_server() -> None:
    def legacy_server(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": "https://auth.lybkov.ru",
                    "authorization_endpoint": "https://auth.lybkov.ru/oauth/authorize",
                    "token_endpoint": "https://auth.lybkov.ru/oauth/token",
                    "jwks_uri": "https://auth.lybkov.ru/.well-known/jwks.json",
                    "auth_api_version": "v1",
                    "auth_integration_contract_version": "1.4",
                    "auth_diagnostic_contract_version": "1.0",
                },
            )
        if request.url.path.endswith("/register-requests/intents/recovery"):
            return httpx.Response(404, json={"error": "not_found"})
        raise AssertionError(f"Unexpected path: {request.url.path}")

    with TemporaryDirectory() as directory:
        store = FileCredentialsStore(
            Path(directory) / "credentials.json", encryption_key=bytes(range(32))
        )
        store.save(
            RegistrationState(
                app_id="foundation-r06-probe",
                instance_private_jwk={"kty": "OKP", "crv": "Ed25519", "d": "x", "x": "y"},
                operation_id="op-1234567890123456",
                request_hash="a" * 64,
            )
        )
        client = AuthClient(
            _cfg(), credentials_store=store, transport=httpx.MockTransport(legacy_server)
        )
        try:
            report = client.initialize()
            assert report.registration_recovery_supported is False
            with pytest.raises(RegistrationError) as exc:
                client.registration.resume_registration()
            assert exc.value.code == "registration_recovery_unsupported"
        finally:
            client.close()

    # T06: concurrent lock rejection
    lock = InMemoryLock()
    assert lock.acquire("reg:foundation-r06-probe", "other", 10.0)
    client_locked = AuthClient(_cfg(), lock=lock, transport=httpx.MockTransport(legacy_server))
    try:
        with pytest.raises(RegistrationPendingError):
            client_locked.registration.ensure_registered()
    finally:
        client_locked.close()

    async def check_async_lock_and_terminal() -> None:
        alock = AsyncInMemoryLock()
        assert await alock.acquire("reg:foundation-r06-probe", "other", 10.0)
        aclient = AsyncAuthClient(_cfg(), lock=alock, transport=httpx.MockTransport(legacy_server))
        try:
            with pytest.raises(RegistrationPendingError):
                await aclient.registration.ensure_registered()
        finally:
            await aclient.aclose()

        for terminal in ("expired", "rejected"):

            def term_server(request: httpx.Request, st: str = terminal) -> httpx.Response:
                body = json.loads(request.content.decode())
                return httpx.Response(
                    200,
                    json={
                        "operation_id": body["operation_id"],
                        "intent_id": "intent-term",
                        "request_id": None,
                        "status": st,
                        "expires_at": datetime.now(UTC).isoformat(),
                        "request_hash": "0" * 64,
                        "authorize_url": None,
                    },
                )

            with TemporaryDirectory() as d2:
                st2 = FileCredentialsStore(Path(d2) / "c.json", encryption_key=bytes(range(32)))
                c2 = AsyncAuthClient(
                    _cfg(), credentials_store=st2, transport=httpx.MockTransport(term_server)
                )
                try:
                    await c2.registration._logic.aensure_state_with_key("foundation-r06-probe")
                    st2.update(
                        lambda s: RegistrationState(
                            app_id=s.app_id,
                            instance_private_jwk=s.instance_private_jwk,
                            operation_id="op-term-1234567890",
                            request_hash="0" * 64,
                        )
                    )
                    with pytest.raises(RegistrationError) as err:
                        await c2.registration.ensure_registered()
                    assert err.value.code == f"registration_{terminal}"
                finally:
                    await c2.aclose()

    asyncio.run(check_async_lock_and_terminal())


def test_t15_t16_t17_migration_and_storage_adapters() -> None:
    legacy_040_payload = {
        "app_id": "foundation-r06-probe",
        "instance_private_jwk": {"kty": "OKP", "crv": "Ed25519", "d": "d", "x": "x"},
        "version": 3,
        "request_id": "req-040",
        "status": "approved",
        "oauth_client_id": "oauth-040",
        "client_id": "client-040",
        "client_secret": "secret-040",
        "approved_scopes": ["openid", "profile"],
    }
    migrated = RegistrationState.from_storage_dict(legacy_040_payload)
    assert migrated.client_id == "client-040"
    assert migrated.client_secret is not None
    assert migrated.client_secret.get_secret_value() == "secret-040"
    assert migrated.operation_id is None

    migrated.operation_id = "op-migrated-1234567890"
    migrated.request_hash = "b" * 64
    roundtrip = RegistrationState.from_storage_dict(migrated.to_storage_dict())
    assert roundtrip.operation_id == "op-migrated-1234567890"
    assert roundtrip.client_id == "client-040"

    with TemporaryDirectory() as directory:
        sqlite_store = SQLiteStorage(Path(directory) / "state.db", encryption_key=b"r" * 32)
        sqlite_store.save(roundtrip)
        loaded_sqlite = sqlite_store.load()
        assert loaded_sqlite is not None
        assert loaded_sqlite.operation_id == "op-migrated-1234567890"

        from sqlalchemy import create_engine
        from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
        from sqlalchemy.orm import sessionmaker

        sa_engine = create_engine(f"sqlite:///{Path(directory) / 'sa.db'}")
        sa_storage = SQLAlchemyStorage(sessionmaker(bind=sa_engine), encryption_key=b"r" * 32)
        sa_storage.create_tables(sa_engine)
        try:
            sa_storage.save(roundtrip)
            loaded = sa_storage.load()
            assert loaded is not None
            assert loaded.operation_id == "op-migrated-1234567890"
        finally:
            sa_engine.dispose()

        async def check_async_sa() -> None:
            asa_engine = create_async_engine(f"sqlite+aiosqlite:///{Path(directory) / 'asa.db'}")
            asa = AsyncSQLAlchemyStorage(
                async_sessionmaker(bind=asa_engine, expire_on_commit=False),
                encryption_key=b"r" * 32,
            )
            await asa.create_tables(asa_engine)
            try:
                await asa.credentials_store().save(roundtrip)
                loaded_a = await asa.credentials_store().load()
                assert loaded_a is not None
                assert loaded_a.operation_id == "op-migrated-1234567890"
            finally:
                await asa_engine.dispose()

        asyncio.run(check_async_sa())
