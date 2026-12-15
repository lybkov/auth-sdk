"""Synchronous integration example for lybkov-auth."""

from __future__ import annotations

from pathlib import Path

from lybkov_auth import (
    PRODUCTION_ISSUER,
    AuthClient,
    AuthConfig,
    DeletionRequest,
    DeletionResult,
    FileCredentialsStore,
)


def delete_user_data(request: DeletionRequest) -> DeletionResult:
    """Application-owned handler for Data Deletion Contract 1.0."""
    # Delete user records in application DB and write tombstone to prevent backup restore.
    _ = request.user_id
    return DeletionResult(
        personal_data_deleted=True,
        sessions_revoked=True,
        backup_restore_protected=True,
    )


def main() -> None:
    config = AuthConfig(
        issuer=PRODUCTION_ISSUER,
        application_slug="example",
        application_name="Example",
        application_url="https://example.lybkov.ru",
        application_version="1.0.0",
        redirect_uri="https://example.lybkov.ru/auth/callback",
        post_logout_redirect_uri="https://example.lybkov.ru/",
        scopes=("openid", "profile", "email", "offline_access"),
    )
    creds_store = FileCredentialsStore(Path("./data/auth_credentials.json"))

    with AuthClient(config, credentials_store=creds_store) as auth:
        auth.data_deletion.register_handler(delete_user_data)
        compat = auth.initialize(send_diagnostics=False)
        print("Compatibility:", compat.status)

        login_url, pending = auth.oauth.create_authorization_url()
        print("Redirect user to:", login_url, "state:", pending.state)


if __name__ == "__main__":
    main()
