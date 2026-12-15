# Безопасность (`lybkov-auth`)

- **HTTPS и TLS:** вне `localhost`/`127.0.0.1`/`::1` обязательны HTTPS и проверка TLS-сертификатов.
- **Защита от SSRF:** `validate_outbound_url` блокирует приватные, loopback, link-local, CGNAT и зарезервированные IP-диапазоны, запрещает редиректы (`follow_redirects=False`) и проверяет URL из Discovery.
- **Защита от OAuth Mix-Up:** проверка `iss` в callback и `iss`/`aud`/`azp`/`nonce` в `id_token`.
- **Защита от CSRF и Replay:** одноразовый `state`, `nonce`, `jti` anti-replay для Back-Channel Logout и Data Deletion, `csrf_token` с `hmac.compare_digest`.
- **Защита от Session Fixation:** генерация нового `session.id` при каждом входе.
- **Fail Closed:** таймаут `1.5` с для `POST /api/v1/access/validate`, отказ `503` при сбоях, отсутствие положительного кеша.
- **Защита секретов:** `SecretValue`, маскировка паттернов в `AuthError`, запрет передачи секретов в браузер, логи и диагностику.
- **Ограничение размеров:** `max_response_bytes=262144` (256 KiB для JSON), `max_avatar_bytes=5242880` (5 MiB для аватаров).
