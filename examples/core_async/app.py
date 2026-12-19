"""Minimal runnable asynchronous Core example for lybkov-auth 0.2.0."""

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
    _ = request.user_id
    return DeletionResult(
        personal_data_deleted=True,
        sessions_revoked=True,
        backup_restore_protected=True,
    )


def build_client(issuer: str = PRODUCTION_ISSUER) -> AsyncAuthClient:
    config = AuthConfig(
        storage_encryption_key=SecretValue(os.environ["LYBKOV_AUTH_STORAGE_ENCRYPTION_KEY"]),
        issuer=issuer,
        application_slug="example-async",
        application_name="Example Async App",
        application_url="https://example.lybkov.ru",
        application_version="0.2.0",
        redirect_uri="https://example.lybkov.ru/auth/callback",
        post_logout_redirect_uri="https://example.lybkov.ru/",
        scopes=("openid", "profile", "email", "offline_access"),
    )
    client = AsyncAuthClient(
        config,
        credentials_store=FileCredentialsStore(
            Path("./data/creds.json"), encryption_key=config.storage_encryption_key
        ),
    )
    client.data_deletion.register_handler(delete_user_data)
    return client


async def main() -> None:
    async with build_client() as auth:
        compat = await auth.initialize(send_diagnostics=False)
        print("Compatibility:", compat.status)


if __name__ == "__main__":
    asyncio.run(main())
