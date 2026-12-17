"""Minimal runnable FastAPI BFF application with lybkov-auth 0.2.0."""

from __future__ import annotations

from fastapi import Depends, FastAPI

from lybkov_auth import (
    PRODUCTION_ISSUER,
    AuthConfig,
    DeletionRequest,
    DeletionResult,
    UserContext,
)
from lybkov_auth.adapters.fastapi import FastAPIAuth


def create_example_app(
    config: AuthConfig | None = None,
    *,
    session_store: object | None = None,
    transport: object | None = None,
) -> tuple[FastAPI, FastAPIAuth]:
    cfg = config or AuthConfig(
        issuer=PRODUCTION_ISSUER,
        application_slug="fastapi-example",
        application_name="FastAPI Example",
        application_url="https://example.lybkov.ru",
        application_version="0.2.0",
        redirect_uri="https://example.lybkov.ru/auth/callback",
        scopes=("openid", "profile", "email", "offline_access"),
    )
    app = FastAPI(title="lybkov-auth FastAPI Example")
    auth = FastAPIAuth(cfg, session_store=session_store, transport=transport)

    @auth.data_deletion_handler()
    async def handle_deletion(req: DeletionRequest) -> DeletionResult:
        _ = req.user_id
        return DeletionResult(
            personal_data_deleted=True,
            sessions_revoked=True,
            backup_restore_protected=True,
        )

    auth.install(app)

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/registration-status")
    async def registration_status() -> dict[str, object]:
        st = await auth.client.registration.get_registration_status()
        return {
            "app_id": st.app_id,
            "status": st.status,
            "is_registered": st.is_registered,
            "auto_recovery_available": st.auto_recovery_available,
        }

    @app.get("/api/profile")
    async def profile(user: UserContext = Depends(auth.require_user)) -> dict[str, object]:
        return {"subject": user.subject, "issuer": user.issuer, "roles": list(user.roles)}

    @app.get("/api/items")
    async def items(
        user: UserContext = Depends(auth.require_permission("items.read")),
    ) -> dict[str, object]:
        return {"items": [], "subject": user.subject}

    return app, auth


if __name__ == "__main__":
    import uvicorn

    app, _ = create_example_app()
    uvicorn.run(app, host="127.0.0.1", port=8000)
