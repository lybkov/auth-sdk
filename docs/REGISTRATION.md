# Автоматическая регистрация приложений (`RegistrationManager`)

Реализует **App Registration Contract 1.0**:

1. **Манифест:** `build_manifest_from_config(config)` или `load_manifest_file("app-manifest.json")`. Секреты в манифесте запрещены.
2. **Well-Known Challenge:**
   - `create_intent_challenge(app_id, domain)` → `POST /api/v1/applications/register-requests/intents/challenges`
   - Разместите `{"app_id": ..., "challenge_token": ...}` на `https://<domain>/.well-known/auth-app-verification.json`
   - `verify_intent_challenge(challenge_id)` → `POST .../verify`
3. **Browser Connect Intent (Registration Recovery 1.0):**
   - `prepare_connect_intent(manifest)` сохраняет `operation_id` и `request_hash` в `CredentialsStore` **до** отправки запроса, подписывает Ed25519 PoP (`aud="auth:app-connect-intent"`, `op="intent"`, `operation_id`, `request_hash`) и возвращает `PreparedConnectionIntent(intent_id, authorize_url, expires_at, operation_id)`.
   - При потере ответа или перезапуске `resume_registration()` / `ensure_registered()` автоматически восстанавливает `intent_id`, `authorize_url` и `request_id` через `POST /intents/recovery` (подробнее см. [REGISTRATION_RECOVERY.md](REGISTRATION_RECOVERY.md)).
4. **Ожидание и получение credentials:**
   - `poll_status(request_id)` или `wait_for_approval(request_id=..., timeout=...)` (при `request_id=None` ожидает через `resume_registration()`).
   - При `rejected` / `cancelled` / `expired` выбрасывается `RegistrationError` без повторной отправки заявки.
   - При повторном запуске `ensure_registered()` использует сохранённые локальные credentials, а при потере ответа `exchange-credentials` на Auth `1.6` (`Registration Recovery 1.1`) автоматически восстанавливает их через `POST /intents/recovery/credentials` без участия владельца (или по `recovery_challenge_id` при ручном сценарии).
   - Для защиты от дублирования заявок при конкурентном запуске передавайте `DistributedLock` (`RedisDistributedLock`).
