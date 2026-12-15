# Контракт BFF и Frontend (`FRONTEND_BFF_CONTRACT.md`)

Все веб-фронтенды (React, Vue, SPA) работают через BFF-маршруты FastAPI или Django (`/auth/*`):

| Маршрут | Метод | Назначение | Ответ / Cookies |
|---|---|---|---|
| `/auth/login` | `GET` | Редирект на Auth OAuth | `302` |
| `/auth/callback` | `GET` | Обмен кода на сессию | `302` + `HttpOnly` session cookie + CSRF cookie |
| `/auth/logout` | `POST` | Локальный выход (требует `X-CSRF-Token`) | `200 {"logged_out": true}` |
| `/auth/logout/global` | `POST` | Глобальный SSO-выход (требует `X-CSRF-Token`) | `200 {"logout_url": "..."}` |
| `/auth/session` | `GET` | Состояние сессии | `200 {"authenticated": true, "expires_at", "user"}` |
| `/auth/me` | `GET` | Актуальный профиль | `200 UserContext JSON` |
| `/auth/avatar` | `GET` | Проксирование защищённого аватара | `200 image/*` (`Cache-Control: no-store`) |
| `/auth/profile` | `GET` | Переход в профиль Auth | `302` |
| `/auth/registration/status` | `GET` | Статус подключения приложения | `200 {"status": "..."}` |

- `access_token`, `refresh_token`, `client_secret` **никогда** не передаются в браузер.
- `return_to` проверяется на принадлежность origin приложения (`validate_return_url`).
- Ошибки возвращаются в формате `{"error": {"code": "...", "message": "..."}}` с кодами `401`, `403`, `503`.
