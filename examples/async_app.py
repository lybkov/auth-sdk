"""Asynchronous integration example for lybkov-auth."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

from lybkov_auth import (
    PRODUCTION_ISSUER,
    AsyncAuthClient,
    AuthConfig,
    DeletionRequest,
    DeletionResult,
    FileCredentialsStore,
    SecretValue,
)


async def delete_user_data(request: DeletionRequest) -> DeletionResult:
    """Application-owned async handler for Data Deletion Contract 1.0."""
    _ = request.user_id
    return DeletionResult(
        personal_data_deleted=True,
        sessions_revoked=True,
        backup_restore_protected=True,
    )


async def main() -> None:
    config = AuthConfig(
        storage_encryption_key=SecretValue(os.environ["LYBKOV_AUTH_STORAGE_ENCRYPTION_KEY"]),
        issuer=PRODUCTION_ISSUER,
        application_slug="example",
        application_name="Example",
        application_url="https://example.lybkov.ru",
        application_version="1.0.0",
        redirect_uri="https://example.lybkov.ru/auth/callback",
        post_logout_redirect_uri="https://example.lybkov.ru/",
        scopes=("openid", "profile", "email", "offline_access"),
    )
    creds_store = FileCredentialsStore(
        Path("./data/auth_credentials.json"), encryption_key=config.storage_encryption_key
    )

    async with AsyncAuthClient(config, credentials_store=creds_store) as auth:
        auth.data_deletion.register_handler(delete_user_data)
        compat = await auth.initialize(send_diagnostics=False)
        print("Compatibility:", compat.status)

        login_url, pending = await auth.oauth.create_authorization_url()
        print("Redirect user to:", login_url, "state:", pending.state)


if __name__ == "__main__":
    asyncio.run(main())
