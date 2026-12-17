# Контракт BFF и Frontend (`FRONTEND_BFF_CONTRACT.md`)

Все веб-фронтенды (React, Vue, SPA) работают через BFF-маршруты FastAPI или Django (`/auth/*`):

| Маршрут | Метод | Назначение | Ответ / Cookies |
|---|---|---|---|
| `/auth/login` | `GET` | Редирект на Auth OAuth (`?return_to=...&prompt=login\|none`) | `302` |
| `/auth/callback` | `GET` | Обмен кода на сессию, восстановление `return_to` из `state` | `302` + `HttpOnly` session cookie + CSRF cookie |
| `/auth/logout` | `POST` | Локальный выход (требует `X-CSRF-Token`) | `200 {"logged_out": true}` |
| `/auth/logout/global` | `POST` | Глобальный SSO-выход (требует `X-CSRF-Token`) | `200 {"logout_url": "..."}` |
| `/auth/session` | `GET` | Состояние сессии | `200 {"authenticated": true, "expires_at", "user"}` |
| `/auth/me` | `GET` | Актуальный профиль | `200 UserContext JSON` |
| `/auth/avatar` | `GET` | Проксирование защищённого аватара | `200 image/*` (`Cache-Control: no-store`) |
| `/auth/profile` | `GET` | Переход в профиль Auth (`?return_to=...`) | `302` |
| `/auth/registration/status` | `GET` | Статус подключения приложения | `200 {"status": "..."}` |
| `/auth/backchannel-logout` | `POST` | Webhook Back-Channel Logout (`logout_token`) | `200 {"status", "revoked_sessions"}` |
| `/auth/data-deletion` | `POST` | Webhook Data Deletion Contract 1.0 | `200` receipt JSON |
| `/auth/data-deletion/status` | `GET` | Готовность обработчика удаления данных | `200 {"ready": bool, "contract_version": "1.0"}` |

- `access_token`, `refresh_token`, `client_secret` **никогда** не передаются в браузер.
- `return_to` валидируется через `validate_return_url` (только относительные пути `/` без `//`, `/\`, `\@`, либо origin приложения) и сохраняется в `AuthorizationRequest` на время OAuth-редиректа.
- `prompt` валидируется по стандарту OIDC (`none`, `login`, `consent`, `select_account`); невалидные значения игнорируются.
- `FastAPIAuth` поддерживает lifecycle-хуки `on_login(user, session)` и `on_logout(session)`.
- Ошибки возвращаются в формате `{"error": {"code": "...", "message": "..."}}` с кодами `401`, `403`, `503`.
