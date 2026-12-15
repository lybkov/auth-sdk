# Автоматическая регистрация приложений (`RegistrationManager`)

Реализует **App Registration Contract 1.0**:

1. **Манифест:** `build_manifest_from_config(config)` или `load_manifest_file("app-manifest.json")`. Секреты в манифесте запрещены.
2. **Well-Known Challenge:**
   - `create_intent_challenge(app_id, domain)` → `POST /api/v1/applications/register-requests/intents/challenges`
   - Разместите `{"app_id": ..., "challenge_token": ...}` на `https://<domain>/.well-known/auth-app-verification.json`
   - `verify_intent_challenge(challenge_id)` → `POST .../verify`
3. **Browser Connect Intent:**
   - `prepare_connect_intent(manifest)` подписывает Ed25519 PoP (`aud="auth:app-connect-intent"`, `op="intent"`) и возвращает `PreparedConnectionIntent(intent_id, authorize_url)`.
4. **Ожидание и получение credentials:**
   - `poll_status(request_id)` или `wait_for_approval(request_id, timeout=...)`.
   - При `rejected` / `cancelled` / `expired` выбрасывается `RegistrationError` без повторной отправки заявки.
   - При повторном запуске `ensure_registered()` использует сохранённые локальные credentials без повторной регистрации.
   - Для защиты от дублирования заявок при конкурентном запуске передавайте `DistributedLock` (`RedisDistributedLock`).
