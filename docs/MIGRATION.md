# Миграция с `auth-sdk` на `lybkov-auth`

Новая библиотека полностью совместима со схемой хранения `auth-sdk` и не требует повторной регистрации приложений или принудительного завершения действующих сессий.

## 1. Миграция файла credentials (`FileRegistrationStore` → `FileCredentialsStore`)

```python
from lybkov_auth import migrate_credentials_file

result = migrate_credentials_file(
    "/var/lib/app/auth_registration.json",
    "/var/lib/app/lybkov_credentials.json",
)
print(result.status)  # "migrated" или "already_migrated"
```

- Операция атомарна (`0o600`, `fsync`, `os.replace`) и идемпотентна.
- Исходный файл **не удаляется**; целевой файл верифицируется чтением сразу после записи.

## 2. Миграция действующих сессий Redis

```python
from lybkov_auth import AuthConfig, SecretValue, migrate_redis_sessions

cfg = AuthConfig(
    issuer="https://auth.lybkov.ru",
    client_id="existing-client-id",
    client_secret=SecretValue("existing-client-secret"),
)
res = migrate_redis_sessions(
    "redis://:password@127.0.0.1:6379/0",
    source_config=cfg,
    source_prefix="auth_sdk:v1",
    target_prefix="lybkov_auth:v1",
)
print(res.migrated_sessions, res.skipped_sessions, res.lock_busy, res.lock_lost)
```

Начиная с **0.3.1**–**0.3.3**:

- Межпроцессная Redis-блокировка с автоматическим продлением владельцем.
- Атомарный перенос сессии (проверка владения lock + запись target + удаление source в одном Lua).
- После потери lock устаревший процесс больше не изменяет данные (`lock_lost=True`).
- Удалённые и отозванные сессии не восстанавливаются при повторном запуске (source удаляется после успешного переноса).
- Истёкшие сессии удаляются из source; нерасшифрованные записи **сохраняются** и не импортируются; done-маркер не ставится, пока такие записи остаются (`undecryptable_sessions`).
- Опциональный `decode_session(key, session_id, doc)` — внешняя конвертация устаревших форматов после штатных декодеров (0.3.3).
- После аварийного завершения миграцию можно безопасно продолжить; done-маркер без TTL выставляется только когда source пуст и нет undecryptable.
- Публичный API вызова совместим с 0.3.0; опционально `lock_ttl_sec`.

## 3. Соответствие импортов

## 4. Обновление с `0.4.0` на `0.5.0`

- **Миграция `RegistrationState`:** все новые поля (`operation_id`, `intent_id`, `authorize_url`, `request_hash`, `expires_at`, `verification_method`, `return_to`, `state_hash`, `last_attempt_at`, `last_error_code`, `recovery_status`) опциональны и автоматически читаются как `None` из состояния 0.4.0 без потери `client_id`, `client_secret` и ключей.
- **Совместимость с Auth 1.4:** при отсутствии `auth_registration_recovery_supported=true` в discovery метод `resume_registration()` явно выбрасывает `RegistrationError(code="registration_recovery_unsupported")`.
- **Публичный API:** `ensure_registered()`, `prepare_connect_intent()` и `wait_for_approval()` полностью обратно совместимы с вызовами 0.4.0; добавлены `resume_registration()` и `get_registration_status()`. На Auth `1.6` (`Registration Recovery 1.1`) потерянный ответ `exchange-credentials` восстанавливается автоматически без `recovery_challenge_id`.

| Старый `auth_sdk` | Новый `lybkov_auth` |
|---|---|
| `AuthSDK` / `AsyncAuthSDK` | `AuthClient` / `AsyncAuthClient` |
| `FileRegistrationStore` | `FileCredentialsStore` |
| `AuthSDKError` | `AuthError` |
| `AuthorizationError` | `PermissionDeniedError` |

## Обновление файловых хранилищ SEC-03

Для каждого приложения выделите отдельный случайный ключ хранения из 32 байт и
сохраните его в менеджере секретов. Получить значение для переменной
`LYBKOV_AUTH_STORAGE_ENCRYPTION_KEY` можно командой `openssl rand -base64 32`.
У передаваемых вручную `FileCredentialsStore` и `FileSessionStore` ключ задаётся
параметром `encryption_key`. При передаче `bytes` используйте 32 исходных байта.
При передаче `SecretValue` используйте текст Base64. Задайте каждому приложению
свои `namespace` и пути файлов.

Остановите процессы, которые записывают в старое хранилище, и создайте защищённую
резервную копию. Выполните перенос credentials в отдельный файл через
`migrate_credentials_file(old_path, new_path, encryption_key=key, namespace=namespace)`.
В качестве `namespace` используйте значение целевого хранилища. При задании пути
через `AuthConfig.credentials_store` SDK формирует его как
`<issuer>|<application_slug или client_id>`. По завершении переключите приложение на
`new_path`. Исходный файл сохраняется для отката. Ограничьте доступ к нему как
к открытому секрету. Для копирования уже зашифрованного файла в новый передайте
исходный ключ и пространство имён через `source_encryption_key` и
`source_namespace`. Путь входит в контекст шифрования, поэтому смену пути
выполняйте через миграцию.

Для сессий создайте `FileSessionStore(path, encryption_key=key, namespace=namespace)`
с текущим путём. Вызовите `migrate_legacy()` для старого открытого файла или
`migrate_legacy(legacy_encryption_key=old_key)` для ранее шифрованных записей.
Вызов атомарно заменяет файл и сохраняет записи ротации. Повторный запуск
проверяет зашифрованный файл, оставляя его на месте. Для отката восстановите
защищённую копию на прежний путь с прежней версией SDK.

До обновления дождитесь истечения незавершённых OAuth-операций либо начните вход
заново после обновления. FastAPI и Django выдают отдельную cookie для проверки
браузера. При смене origin между входом и callback эта cookie браузером не
передаётся. Документы Discovery должны указывать origin issuer для OAuth
endpoints, которым передаются credentials. Защищённые SVG-аватары следует
заменить на PNG, JPEG или WebP.


## SEC-03.10 — частичное изменение Redis key configuration

Штатный запуск Redis sessions без независимого `encryption_key` теперь запрещён,
даже если в `AuthConfig` задан `client_secret`. Явные raw-ключи длиной 32 байта
сохраняют прежнее представление записей. `SecretValue` теперь содержит Base64
32 байтов, а не произвольную парольную строку. Простая замена прежней строки
ключа новым значением не перешифровывает данные.

Не переключайте существующее хранилище, использующее OAuth-derived ключ,
на новый ключ без миграции: старые записи не будут читаться. Встроенный
`migrate_redis_sessions` с независимым 32-байтным ключом проверен; автоматический
переход с OAuth-derived ключа в рамках этого изменения не реализован.
Существующий параметр `decode_session` позволяет явно подключать декодер старого
формата; полноценный переход должен быть реализован и проверен в SEC-03.11.
Производственные данные этим изменением не мигрировались.

Версионированный формат, keyring и ротация ключей ещё не реализованы.
Безопасный вывод предыдущего ключа из эксплуатации пока не поддерживается.
