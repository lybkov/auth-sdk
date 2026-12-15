# Удаление персональных данных (Data Deletion Contract 1.0)

Модуль `auth.data_deletion` реализует протокол M3.1:

1. **Регистрация обработчика:**
   ```python
   auth.data_deletion.register_handler(delete_user_data, readiness_checker=check_db)
   ```
2. **Регистрация capability в Auth:**
   ```python
   auth.data_deletion.register_capability(
       handler_uri="https://app.lybkov.ru/auth/data-deletion",
       enabled=True,
   )
   ```
3. **Обработка входящего запроса (`handle_request(payload)`):**
   - Проверяет подпись `RS256` по JWKS, `typ == "data-deletion+jwt"`, `iss`, `aud == client_id`, `contract_version == "1.0"`, `exp - iat <= 120`, и `jti` (anti-replay).
   - Для `event == "user.data_deletion_probe"` возвращает `{"ready": true, "contract_version": "1.0"}` **без вызова** фактического удаления.
   - Для `event == "user.data_deletion_requested"` проверяет идемпотентность (`request_id`), вызывает обработчик, сохраняет квитанцию и отправляет результат в `POST /api/v1/applications/data-deletion/requests/{request_id}/status` с повторными попытками при `503`.
   - SDK никогда не объявляет удаление завершённым (`completed`), если обработчик не вернул `DeletionResult(personal_data_deleted=True, sessions_revoked=True, backup_restore_protected=True, retained=())`.
