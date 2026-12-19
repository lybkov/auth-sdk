# Управление сессиями (`SessionManager` / `AsyncSessionManager`)

- **Защита от Session Fixation:** `create_session(tokens, user)` всегда генерирует новые криптостойкие `session.id` и `session.csrf_token`. Время жизни ограничено `min(local_session_ttl_seconds, user.session_expires_at)`.
- **Координированный Refresh Token Rotation:**
  - `authenticate(session_id, ...)` автоматически обновляет `access_token` при приближении истечения (или после 401 от `/api/v1/access/validate`).
  - `begin_rotation` / `complete_rotation` / `abandon_rotation` гарантируют, что при конкурентных запросах одной сессии только один процесс вызывает `/oauth/token`, а остальные ожидают и получают обновлённую сессию.
  - При временной недоступности Auth (`503` / `429` / таймаут) локальная сессия **сохраняется**.
  - При подтверждённом отзыве (`401` / `invalid_grant`) локальная сессия удаляется.
- **Выход:**
  - `logout_local(session_id)` — отзыв `refresh_token` и удаление локальной сессии.
  - `logout_global(session_id)` — удаление локальной сессии и формирование URL RP-Initiated Logout.
  - `revoke_matching(subject, sid)` — отзыв всех сессий пользователя/сессии при Back-Channel Logout.

`logout_local()` удаляет локальную сессию перед запросом отзыва refresh-токена.
Если Auth отклоняет запрос или недоступен, SDK передаёт ошибку вызывающему коду.
