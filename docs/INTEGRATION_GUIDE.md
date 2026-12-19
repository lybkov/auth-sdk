# Руководство по интеграции `lybkov-auth` (Integration Guide)

> **Самодостаточная спецификация:** Этот документ содержит всё необходимое для подключения нового или существующего Python-приложения к централизованной системе **Auth** (`https://auth.lybkov.ru`, API v1, Integration Contract 1.4) с помощью библиотеки `lybkov-auth` (`lybkov_auth`), без изучения исходного кода сервера Auth.

---

## 1. Установка

Библиотека распространяется через приватный GitHub-репозиторий `lybkov/auth-sdk` (Python 3.11+):

```bash
pip install "lybkov-auth @ git+ssh://git@github.com/lybkov/auth-sdk.git@v0.1.0"
```

Или через `uv`:

```bash
uv pip install "lybkov-auth @ git+ssh://git@github.com/lybkov/auth-sdk.git@v0.1.0"
```

---

## 2. Минимальная конфигурация и инициализация

### Синхронный клиент (`AuthClient`)

```python
from pathlib import Path
from lybkov_auth import (
    PRODUCTION_ISSUER,
    AuthClient,
    AuthConfig,
    FileCredentialsStore,
)

config = AuthConfig(
    issuer=PRODUCTION_ISSUER,
    application_slug="example",
    application_name="Example",
    application_url="https://example.lybkov.ru",
    application_version="1.0.0",
    redirect_uri="https://example.lybkov.ru/auth/callback",
    post_logout_redirect_uri="https://example.lybkov.ru/",
    scopes=("openid", "profile", "email", "offline_access"),
    credentials_store=Path("./data/auth_credentials.json"),
    session_store="redis://:password@127.0.0.1:6379/0",
)

with AuthClient(config) as auth:
    compat = auth.initialize(send_diagnostics=True)
```

### Асинхронный клиент (`AsyncAuthClient`)

```python
from lybkov_auth import AsyncAuthClient, AuthConfig

async with AsyncAuthClient(config) as auth:
    compat = await auth.initialize(send_diagnostics=True)
```

> **Важно:** Не вызывайте `asyncio.run()` внутри уже запущенного event loop; используйте `AsyncAuthClient` в асинхронных приложениях (FastAPI, Starlette, aiohttp).

---

## 3. Автоматическая регистрация приложения

1. При запуске SDK проверяет `credentials_store` (`FileCredentialsStore`, права `0o600`).
2. Если `client_id` и `client_secret` уже сохранены, повторная регистрация **не выполняется** (`auth.registration.ensure_registered()`).
3. Если приложение ещё не зарегистрировано:
   - Выпустите и проверьте `well_known` challenge:
     ```python
     challenge = auth.registration.create_intent_challenge("example", "example.lybkov.ru")
     # Разместите {"app_id": "example", "challenge_token": challenge.challenge_token}
     # по адресу https://example.lybkov.ru/.well-known/auth-app-verification.json
     auth.registration.verify_intent_challenge(challenge.challenge_id)
     intent = auth.registration.prepare_connect_intent()
     # Перенаправьте владельца на intent.authorize_url
     ```
   - После подтверждения владельцем в Auth дождитесь одобрения и получите credentials:
     ```python
     req = auth.registration.wait_for_approval(request_id, timeout=120.0)
     ```
   - Credentials атомарно сохраняются в `FileCredentialsStore` и применяются ко всем компонентам `AuthClient` / `AsyncAuthClient`.

---

## 4. OAuth 2.0 / OIDC и сессии (BFF)

1. **Начало входа:**
   ```python
   login_url, pending = auth.oauth.create_authorization_url()
   # Редирект браузера на login_url
   ```
2. **Обработка callback:**
   ```python
   result = auth.oauth.exchange_code(code=code, state=state, iss=iss)
   session = auth.sessions.create_session(result.tokens, result.user)
   session_cookie, csrf_cookie = auth.sessions.cookies(session)
   ```
3. **Защита каждого HTTP-запроса (Fail Closed, таймаут 1,5 с):**
   ```python
   session, decision = auth.sessions.authenticate(
       session_id,
       required_permissions=("items.read",),
       csrf_token=csrf_header,
       verify_csrf=is_mutating_request,
   )
   user = decision.user
   # Идентифицируйте пользователя ТОЛЬКО по (user.issuer, user.subject)
   ```
   - `401` (`AuthenticationError` / `SessionExpiredError`) → редирект на логин или 401.
   - `403` (`PermissionDeniedError`) → **не** делайте редирект на логин, верните 403 «Доступ запрещён».
   - `503` (`AuthUnavailableError` / `RateLimitError`) → **Fail Closed**, верните 503 без удаления локальной сессии.

---

## 5. Проверка ролей, разрешений и WebSocket/SSE

- Проверка ролей и разрешений на объекте `UserContext` (после онлайн-валидации):
  ```python
  user.has_role("administrator")
  user.has_permission("items.read")
  user.has_all_permissions("items.read", "items.write")
  ```
- **WebSocket и SSE:** проверяйте доступ **до** `accept` и далее с интервалом `<= 5` секунд:
  ```python
  auth.ws_guard.check_connect(access_token, required_permissions=("stream.read",))
  ```
  При отзыве доступа немедленно закрывайте соединение с кодом `4401` (`WS_CLOSE_UNAUTHORIZED`).

---

## 6. Профиль пользователя и защищённый аватар

```python
profile = auth.profile.get_profile(session.tokens.access_token)
avatar = auth.profile.get_avatar(
    session.tokens.access_token,
    subject=profile.subject,
    profile_version=profile.profile_version,
)
profile_link = auth.profile.build_profile_url()
```

---

## 7. Удаление персональных данных (Data Deletion Contract 1.0)

```python
from lybkov_auth import DeletionRequest, DeletionResult

async def delete_user_data(request: DeletionRequest) -> DeletionResult:
    # 1. Удалите персональные данные пользователя request.user_id
    # 2. Запишите tombstone (request.user_id, request.generation) для защиты от restore из бэкапа
    return DeletionResult(
        personal_data_deleted=True,
        sessions_revoked=True,
        backup_restore_protected=True,
    )

auth.data_deletion.register_handler(delete_user_data)
```

В HTTP-обработчике вебхука от Auth передайте тело запроса в `await auth.data_deletion.handle_request(payload)` — SDK автоматически проверит подпись `RS256` (`data-deletion+jwt`), `iss`, `aud`, `exp`, защиту от replay (`jti`), идемпотентность и отправит статус в Auth. Readiness probe (`user.data_deletion_probe`) обрабатывается без вызова фактического удаления.

---

## 8. Диагностика (Diagnostic Contract 1.0)

```python
# Ручная отправка (учитывает серверный rate limit >= 30 с)
auth.diagnostics.send_report(fail_silently=True)

# Или фоновая периодическая отправка при инициализации:
auth.initialize(send_diagnostics=True, start_periodic_diagnostics=True)
```

Дополнительные разделы: [CONFIGURATION.md](CONFIGURATION.md), [REGISTRATION.md](REGISTRATION.md), [REGISTRATION_RECOVERY.md](REGISTRATION_RECOVERY.md), [CREDENTIALS.md](CREDENTIALS.md), [AUTHORIZATION.md](AUTHORIZATION.md), [SESSIONS.md](SESSIONS.md), [STORAGE_ADAPTERS.md](STORAGE_ADAPTERS.md), [DATA_DELETION.md](DATA_DELETION.md), [DIAGNOSTICS.md](DIAGNOSTICS.md), [MIGRATION.md](MIGRATION.md), [SECURITY.md](SECURITY.md), [API_REFERENCE.md](API_REFERENCE.md).

FastAPI и Django связывают вход и callback с браузером через отдельную
HttpOnly cookie. Размещайте оба маршрута на одном HTTPS origin и оставляйте
`cookie_secure=True` в рабочей среде. При ошибке отзыва refresh-токена локальная
сессия удаляется, а BFF возвращает ошибку Auth. Для аватаров используйте PNG,
JPEG или WebP, размещённые на origin Auth.
