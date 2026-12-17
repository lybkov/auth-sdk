"""Real Auth 0.1.2 integration test for R06.0.2 Registration Recovery 1.0."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import httpx
import pytest

from lybkov_auth import (
    AsyncAuthClient,
    AuthConfig,
    FileCredentialsStore,
    RegistrationError,
    RegistrationPendingError,
)

REAL_AUTH_URL = os.getenv("LYBKOV_REAL_AUTH_URL", "")
OWNER_COOKIE = os.getenv("LYBKOV_REAL_AUTH_OWNER_COOKIE", "")
ADMIN_COOKIE = os.getenv("LYBKOV_REAL_AUTH_ADMIN_COOKIE", "")

pytestmark = pytest.mark.skipif(
    not REAL_AUTH_URL or not OWNER_COOKIE or not ADMIN_COOKIE,
    reason="Controlled local Auth 0.1.2 server env vars required",
)


def _csrf_headers(client: httpx.Client, base_url: str, session_cookie: str) -> dict[str, str]:
    from urllib.parse import urlsplit

    parsed = urlsplit(base_url)
    cookie_name = "__Host-auth_session" if parsed.scheme == "https" else "auth_dev_session"
    client.cookies.clear()
    client.cookies.set(cookie_name, session_cookie)
    resp = client.get(f"{base_url}/api/v1/auth/csrf", params={"purpose": "session"})
    assert resp.status_code == 200
    csrf_val = str(resp.json()["csrf_token"])
    origin = f"{parsed.scheme}://{parsed.netloc}"
    return {"X-CSRF-Token": csrf_val, "Origin": origin}


def test_real_auth_012_registration_recovery_lifecycle() -> None:
    app_slug = f"sdk-r0602-{uuid4().hex[:8]}"
    config = AuthConfig(
        issuer=REAL_AUTH_URL,
        application_slug=app_slug,
        application_name=f"SDK R06.0.2 {app_slug}",
        application_url=f"https://{app_slug}.lybkov.ru",
        redirect_uri=f"https://{app_slug}.lybkov.ru/callback",
        allow_private_network=True,
        verify_tls=False,
        diagnostics_enabled=False,
    )

    async def run() -> None:
        with TemporaryDirectory() as directory:
            store = FileCredentialsStore(Path(directory) / "credentials.json")
            client1 = AsyncAuthClient(config, credentials_store=store)
            try:
                report = await client1.initialize()
                assert report.registration_recovery_supported is True
                assert report.registration_recovery_version == "1.0"
                intent = await client1.registration.prepare_connect_intent(
                    verification_method="admin_manual"
                )
                assert intent.operation_id is not None
                assert intent.intent_id
            finally:
                await client1.aclose()

            # Simulate restart before owner confirmation
            client2 = AsyncAuthClient(config, credentials_store=store)
            try:
                resumed = await client2.registration.resume_registration()
                assert resumed.status == "awaiting_confirmation"
                assert resumed.intent_id == intent.intent_id

                # Owner confirms intent in Auth
                with httpx.Client(verify=False) as browser:
                    hdrs = _csrf_headers(browser, REAL_AUTH_URL, OWNER_COOKIE)
                    confirm = browser.post(
                        f"{REAL_AUTH_URL}/api/v1/applications/register-requests/intents/{intent.intent_id}/confirm",
                        headers=hdrs,
                    )
                    assert confirm.status_code == 200, confirm.text
                    req_id = confirm.json()["request_id"]

                # SDK recovers request_id without callback
                with pytest.raises(RegistrationPendingError) as pending:
                    await client2.registration.ensure_registered()
                assert pending.value.code == "registration_pending"
                st = store.load()
                assert st is not None and st.request_id == req_id

                # Admin approves request in Auth
                with httpx.Client(verify=False) as admin_http:
                    hdrs = _csrf_headers(admin_http, REAL_AUTH_URL, ADMIN_COOKIE)
                    approve = admin_http.post(
                        f"{REAL_AUTH_URL}/api/v1/admin/app-requests/{req_id}/approve",
                        headers=hdrs,
                        json={},
                    )
                    assert approve.status_code == 200, approve.text

                # SDK exchanges credentials
                conn = await client2.registration.ensure_registered()
                assert conn.request_id == req_id
                assert client2.config.client_id is not None
                assert client2.config.client_secret is not None
                first_secret = client2.config.client_secret.get_secret_value()

                # Simulate lost exchange response: clear local client_id/client_secret
                def _drop_secret(s):  # type: ignore[no-untyped-def]
                    s.client_id = None
                    s.client_secret = None
                    return s

                store.update(_drop_secret)

                with pytest.raises(RegistrationError) as rec_err:
                    await client2.registration.ensure_registered()
                assert rec_err.value.code == "credentials_recovery_required"
                assert first_secret
            finally:
                await client2.aclose()

    asyncio.run(run())
