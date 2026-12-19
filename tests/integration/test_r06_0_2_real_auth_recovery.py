"""Real Auth 0.1.3 integration test for R06.0.3.1 Registration Recovery 1.1."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
import pytest

from lybkov_auth import (
    AsyncAuthClient,
    AuthConfig,
    FileCredentialsStore,
    RegistrationError,
)

REAL_AUTH_URL = os.getenv("LYBKOV_REAL_AUTH_URL", "")
OWNER_COOKIE = os.getenv("LYBKOV_REAL_AUTH_OWNER_COOKIE", "")
ADMIN_COOKIE = os.getenv("LYBKOV_REAL_AUTH_ADMIN_COOKIE", "")

pytestmark = pytest.mark.skipif(
    not REAL_AUTH_URL or not OWNER_COOKIE or not ADMIN_COOKIE,
    reason="Controlled local Auth 0.1.3 server env vars required",
)


def _csrf_headers(client: httpx.Client, base_url: str, session_cookie: str) -> dict[str, str]:
    parsed = urlsplit(base_url)
    cookie_name = "__Host-auth_session" if parsed.scheme == "https" else "auth_dev_session"
    client.cookies.clear()
    client.cookies.set(cookie_name, session_cookie)
    resp = client.get(f"{base_url}/api/v1/auth/csrf", params={"purpose": "session"})
    assert resp.status_code == 200
    csrf_val = str(resp.json()["csrf_token"])
    origin = f"{parsed.scheme}://{parsed.netloc}"
    return {"X-CSRF-Token": csrf_val, "Origin": origin}


def test_real_auth_013_automatic_registration_recovery_e2e() -> None:
    app_slug = f"sdk-r0631-{uuid4().hex[:8]}"
    config = AuthConfig(
        issuer=REAL_AUTH_URL,
        application_slug=app_slug,
        application_name=f"SDK R06.3.1 {app_slug}",
        application_url=f"https://{app_slug}.lybkov.ru",
        redirect_uri=f"https://{app_slug}.lybkov.ru/callback",
        allow_private_network=True,
        verify_tls=False,
        diagnostics_enabled=False,
    )

    async def run() -> None:
        with TemporaryDirectory() as directory:
            store = FileCredentialsStore(
                Path(directory) / "credentials.json", encryption_key=bytes(range(32))
            )
            client1 = AsyncAuthClient(config, credentials_store=store)
            try:
                report = await client1.initialize()
                assert report.registration_recovery_supported is True
                assert report.registration_recovery_version == "1.1"
                intent = await client1.registration.prepare_connect_intent(
                    verification_method="admin_manual"
                )
                assert intent.operation_id is not None
                assert intent.intent_id
            finally:
                await client1.aclose()

            # Owner confirms intent, admin approves (last time owner/admin session is used)
            with httpx.Client(verify=False) as browser:
                hdrs = _csrf_headers(browser, REAL_AUTH_URL, OWNER_COOKIE)
                confirm = browser.post(
                    f"{REAL_AUTH_URL}/api/v1/applications/register-requests/intents/{intent.intent_id}/confirm",
                    headers=hdrs,
                )
                assert confirm.status_code == 200, confirm.text
                req_id = confirm.json()["request_id"]

            with httpx.Client(verify=False) as admin_http:
                hdrs = _csrf_headers(admin_http, REAL_AUTH_URL, ADMIN_COOKIE)
                approve = admin_http.post(
                    f"{REAL_AUTH_URL}/api/v1/admin/app-requests/{req_id}/approve",
                    headers=hdrs,
                    json={},
                )
                assert approve.status_code == 200, approve.text
                oauth_client_id = approve.json()["oauth_client_id"]

            # Simulate exchange-credentials response loss & SDK crash/restart
            client_lost = AsyncAuthClient(config, credentials_store=store)
            try:
                await client_lost.initialize()
                body = client_lost.credentials._logic.build_exchange_body(
                    store.load(),  # type: ignore[arg-type]
                    req_id,
                    oauth_client_id=oauth_client_id,
                )
                lost_resp = await client_lost._transport.request(
                    "POST",
                    f"{REAL_AUTH_URL}/api/v1/applications/register-requests/{req_id}/exchange-credentials",
                    context="Lost exchange",
                    json=body,
                    idempotent=False,
                )
                assert lost_resp.status_code == 200
                lost_secret = lost_resp.json()["client_secret"]
            finally:
                await client_lost.aclose()

            # Restarted SDK automatically recovers credentials via /intents/recovery/credentials
            client2 = AsyncAuthClient(config, credentials_store=store)
            try:
                await client2.initialize()
                conn = await client2.registration.ensure_registered()
                assert conn.request_id == req_id
                assert client2.config.client_id is not None
                assert client2.config.client_secret is not None
                recovered_secret = client2.config.client_secret.get_secret_value()
                assert recovered_secret != lost_secret

                # Simulate lost recovery/credentials response before using secret
                def _drop_secret(s):  # type: ignore[no-untyped-def]
                    s.client_id = None
                    s.client_secret = None
                    return s

                store.update(_drop_secret)
                conn2 = await client2.registration.ensure_registered()
                assert conn2.request_id == req_id
                assert client2.config.client_secret is not None
                final_secret = client2.config.client_secret.get_secret_value()
                assert final_secret != recovered_secret

                # Verify recovered credentials actually work on /oauth/introspect
                with httpx.Client(verify=False) as auth_check:
                    intro = auth_check.post(
                        f"{REAL_AUTH_URL}/oauth/introspect",
                        auth=(client2.config.client_id, final_secret),
                        data={"token": "invalid"},
                    )
                    assert intro.status_code == 200
                    assert intro.json()["active"] is False

                # A03: Once credentials are used, auto_recovery_available becomes False
                store.update(_drop_secret)
                with pytest.raises(RegistrationError) as active_err:
                    await client2.registration.ensure_registered()
                assert active_err.value.code == "credentials_recovery_required"
                st_after = store.load()
                assert st_after is not None and st_after.auto_recovery_available is False
            finally:
                await client2.aclose()

            # Verify restarting with valid credentials does not re-register
            client3 = AsyncAuthClient(config, credentials_store=store)
            try:
                # Restore saved credentials for restart check
                store.update(
                    lambda s: (
                        setattr(s, "client_id", client2.config.client_id)
                        or setattr(s, "client_secret", client2.config.client_secret)
                        or s
                    )
                )
                conn3 = await client3.registration.ensure_registered()
                assert conn3.request_id == req_id
            finally:
                await client3.aclose()

    asyncio.run(run())
