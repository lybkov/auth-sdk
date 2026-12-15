# Устранение неполадок (`TROUBLESHOOTING.md`)

- **`ConfigurationError: Optional dependency ... is required`:** установите нужный extra, например `pip install "lybkov-auth[fastapi]"`.
- **`AuthUnavailableError` (503) / `RateLimitError` (503):** Auth временно недоступен, превышен таймаут `1.5` с или сработал rate limit `429`. Проверьте доступность `issuer` и TLS; локальная сессия пользователя при этом сохраняется.
- **`ResponseValidationError: ... blocked IP range`:** SSRF-защита заблокировала приватный/loopback IP. Для локальной разработки используйте `http://localhost:<port>` или `allowed_local_hosts`.
- **`ResponseValidationError: ... exceeds max size`:** ответ превысил `max_response_bytes` (256 KiB) или `max_avatar_bytes` (5 MiB).
- **`RegistrationPendingError`:** заявка на регистрацию ожидает подтверждения владельцем Auth в App Requests.
