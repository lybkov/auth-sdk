# Управление credentials (`CredentialsManager`)

- **Хранение:** `FileCredentialsStore` с правами `0o600`, `O_NOFOLLOW`, `fcntl.flock`, `fsync` и атомарным `os.replace`.
- **Обмен (`exchange_credentials`):** Одноразовый обмен через `POST /api/v1/applications/register-requests/{request_id}/exchange-credentials` с Ed25519 PoP (`aud="auth:app-credentials"`, `op="exchange"`).
- **Восстановление (`recover_credentials` и Registration Recovery 1.0):** Использует `POST .../recover-exchange` с верифицированным `challenge_id` (`purpose="recovery"`). При потере ответа `exchange-credentials` `ensure_registered()` / `resume_registration()` выявляет `status == "credentials_issued"` или `409 exchange_token_consumed` и при передаче `recovery_challenge_id` автоматически выполняет `recover-exchange` → повторный `exchange-credentials` с отзывом утерянного `ClientCredential`. При временной недоступности Auth локальные credentials **не удаляются**; при ошибке восстановления новая регистрация **не создаётся**.
- **Двухфазная ротация ключа (`rotate_key=True`):**
  1. `pending_instance_private_jwk` сохраняется на диск **до** отправки запроса в Auth.
  2. Старый ключ сохраняется в `previous_instance_private_jwk` до подтверждения.
  3. При аварийном завершении процесса во время ротации следующий запуск автоматически завершает восстановление через `pending_instance_private_jwk`.
- **Проверка (`verify()`):** Проверяет наличие и целостность credentials без раскрытия секретов.
