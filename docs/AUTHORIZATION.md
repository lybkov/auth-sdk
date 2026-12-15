# OAuth 2.0 / OIDC и онлайн-проверка доступа

## OAuth / OIDC (`auth.oauth`)

- `create_authorization_url(...)`: генерирует `state`, `nonce`, PKCE `S256` (`code_verifier`, `code_challenge`), сохраняет в `PendingAuthorizationStore`. Поддерживает `prompt`, `max_age`, `acr_values` для Step-up Authentication.
- `exchange_code(code, state=..., iss=...)`: проверяет `iss` (защита от OAuth Mix-Up), одноразовый `state`, обменивает код на токены, проверяет подпись `RS256` по JWKS, `iss`, `aud`, `azp`, `exp`, `iat`, `nonce` в `id_token`.
- `refresh_tokens(refresh_token)`: одноразовая ротация (никогда не повторяется автоматически при сетевой ошибке).
- `revoke_token(...)`, `introspect_token(...)` (только confidential), `build_logout_url(...)`.
- `auth.backchannel.process(logout_token, auth.sessions)`: проверка `logout+jwt`, `events`, отсутствия `nonce`, anti-replay `jti` и отзыв сессий.

## Онлайн-проверка доступа (`auth.access`) — Fail Closed

- Каждый защищённый запрос проверяется через `POST /api/v1/access/validate` с таймаутом `1.5` секунды (`client_secret_basic`).
- Положительные решения **не кешируются**.
- Недоступность Auth, таймаут, `429` или `5xx` возвращают `AuthUnavailableError` (503) / `RateLimitError` (429).
- `PermissionDeniedError` (403) не должен вызывать повторный редирект на вход.
- Поддерживаются режимы `owner_only` и `multi_user`, а также `WebSocketSSEGuard` / `AsyncWebSocketSSEGuard` (проверка до `accept` и далее `<= 5` с).
