# Управление сессиями (`SessionManager` / `AsyncSessionManager`)

- **Защита от Session Fixation:** `create_session(tokens, user)` всегда генерирует новые криптостойкие `session.id` и `session.csrf_token`. Абсолютное время жизни по умолчанию `DEFAULT_LOCAL_SESSION_TTL_SECONDS = 30 * 86400` (30 дней) и ограничено `min(created_at + local_session_ttl_seconds, user.session_expires_at[, now + local_session_idle_ttl_seconds])`. При обновлении токенов (`_with_tokens`) и проверке (`_with_user`) срок пересчитывается без бесконечного продления, а `FastAPIAuth` синхронизирует `Set-Cookie` для сессии и CSRF.
- **Оптимизация `access/validate` и безопасность кэширования:** `single-flight` включён по умолчанию. Локальный TTL-кэш (`access_cache_ttl_seconds = 15.0`) **выключен по умолчанию (`access_cache_enabled = False`)** для гарантии нулевой задержки отзыва доступа в многоворкерных/многоэкземплярных средах; включается явно только при допустимости задержки до `access_cache_ttl_seconds` для Bearer/ролей. `WebSocketSSEGuard` и `AsyncWebSocketSSEGuard` всегда обходят кэш (`use_cache=False`).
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
