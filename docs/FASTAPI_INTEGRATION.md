# Интеграция с FastAPI (`lybkov-auth[fastapi]`)

> **Самодостаточная инструкция:** Содержит всё необходимое для подключения FastAPI-приложения к центральному Auth (`https://auth.lybkov.ru`, API v1, Integration Contract 1.3).

## 1. Установка

```bash
pip install "lybkov-auth[fastapi,redis] @ git+ssh://git@github.com/lybkov/auth-sdk.git@v0.2.0"
```

## 2. Подключение и Lifecycle

```python
from fastapi import Depends, FastAPI
from lybkov_auth import PRODUCTION_ISSUER, AuthConfig, DeletionRequest, DeletionResult, UserContext
from lybkov_auth.adapters.fastapi import FastAPIAuth

app = FastAPI()
auth = FastAPIAuth(
    AuthConfig(
        issuer=PRODUCTION_ISSUER,
        application_slug="example",
        application_name="Example",
        application_url="https://example.lybkov.ru",
        application_version="0.2.0",
        redirect_uri="https://example.lybkov.ru/auth/callback",
        scopes=("openid", "profile", "email", "offline_access"),
        credentials_store="./data/auth_credentials.json",
        session_store="redis://:password@127.0.0.1:6379/0",
    )
)

@auth.data_deletion_handler()
async def handle_deletion(req: DeletionRequest) -> DeletionResult:
    # Удалите данные req.user_id и запишите tombstone
    return DeletionResult(
        personal_data_deleted=True,
        sessions_revoked=True,
        backup_restore_protected=True,
    )

auth.install(app, prefix="/auth", protect_by_default=False)
```

## 3. Защита маршрутов и WebSocket

```python
@app.get("/api/profile")
async def profile(user: UserContext = Depends(auth.require_user)):
    return {"subject": user.subject, "issuer": user.issuer, "roles": list(user.roles)}

@app.get("/api/items")
async def items(user: UserContext = Depends(auth.require_permission("items.read"))):
    return {"items": []}

@app.get("/api/admin")
async def admin(user: UserContext = Depends(auth.require_role("administrator"))):
    return {"ok": True}

@app.get("/api/public-or-auth")
async def maybe_auth(user: UserContext | None = Depends(auth.optional_user)):
    return {"authenticated": user is not None}
```

Для защиты всех маршрутов по умолчанию передайте `protect_by_default=True, public_paths=("/health",)`.

### WebSocket Guard

```python
from fastapi import WebSocket, WebSocketDisconnect

@app.websocket("/ws")
async def ws_endpoint(websocket: WebSocket):
    user, stop_event, monitor_task = await auth.accept_websocket(
        websocket, required_permissions=("stream.read",)
    )
    try:
        while not stop_event.is_set():
            msg = await websocket.receive_text()
            await websocket.send_text(msg)
    except WebSocketDisconnect:
        pass
    finally:
        stop_event.set()
        monitor_task.cancel()
```

## 4. Готовые BFF-маршруты (`/auth`)

`GET /auth/login`, `GET /auth/callback`, `POST /auth/logout`, `POST /auth/logout/global`, `GET /auth/session`, `GET /auth/me`, `GET /auth/avatar`, `GET /auth/profile`, `POST /auth/backchannel-logout`, `POST /auth/data-deletion`, `GET /auth/data-deletion/status`, `GET /auth/registration/status`.

## 5. Безопасность и ошибки

- `401` (`AuthenticationError` / `SessionExpiredError`) — нет действующей сессии.
- `403` (`PermissionDeniedError` / `CSRFError`) — недостаточно прав; не запускайте редирект на логин.
- `503` (`AuthUnavailableError` / `RateLimitError`) — Auth недоступен или HTTP 429 (Fail Closed, локальная сессия сохраняется).
- Идентифицируйте пользователя строго по `(user.issuer, user.subject)`.
