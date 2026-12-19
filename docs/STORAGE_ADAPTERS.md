# Адаптеры хранения (`lybkov_auth.storage`)

Бизнес-логика SDK полностью отделена от физического хранения через `Protocol`-интерфейсы (`storage.interfaces`).

## Доступные реализации

| Назначение | Memory (тесты) | File / SQLite | Production (Redis / SQL) |
|---|---|---|---|
| Credentials / Registration | `InMemoryCredentialsStore` | `FileCredentialsStore`, `SQLiteStorage` | `RedisSessionStore`*, `PostgreSQLStorage`, `SQLAlchemyStorage`, `DjangoORMStorage` |
| Sessions & Rotation | `InMemorySessionStore` / `Async*` | `FileSessionStore`, `SQLiteStorage` / `Async*` | `RedisSessionStore` / `Async*`, `PostgreSQLStorage` / `Async*`, `SQLAlchemyStorage` / `Async*`, `DjangoORMStorage` |
| OAuth Pending State | `InMemoryPendingAuthorizationStore` / `Async*` | `SQLiteStorage` / `Async*` | `RedisPendingAuthorizationStore` / `Async*`, `PostgreSQLStorage` / `Async*`, `SQLAlchemyStorage` / `Async*`, `DjangoORMStorage` |
| Back-Channel Logout | `InMemoryBackChannelStore` / `Async*` | `SQLiteStorage` / `Async*` | `RedisBackChannelStore` / `Async*`, `PostgreSQLStorage` / `Async*`, `SQLAlchemyStorage` / `Async*`, `DjangoORMStorage` |
| Distributed Locks | `InMemoryLock` / `Async*` | `SQLiteStorage` / `Async*` | `RedisDistributedLock` / `Async*`, `PostgreSQLStorage` / `Async*`, `SQLAlchemyStorage` / `Async*`, `DjangoORMStorage` |
| Data Deletion Receipts & Replay | `InMemoryDataDeletionStore` / `Async*` | `SQLiteStorage` / `Async*` | `RedisDataDeletionStore` / `Async*`, `PostgreSQLStorage` / `Async*`, `SQLAlchemyStorage` / `Async*`, `DjangoORMStorage` |

- `InMemory*` предназначены исключительно для тестов и однопроцессной разработки (`supports_durable_refresh_recovery = False`).
- Все durable-хранилища поддерживают шифрование чувствительных данных (`StorageCipher`, `AES-256-GCM`), атомарный Refresh Recovery 1.0 (`supports_durable_refresh_recovery = True`) и сохранение расширенного `RegistrationState` (включая `operation_id`, `intent_id`, `request_hash`, `expires_at`, `authorize_url` и метаданные диагностики восстановления) через `to_storage_dict()` / `from_storage_dict()`.

## Пользовательский адаптер (`SessionStore` / `AsyncSessionStore`)

При реализации собственного адаптера хранения сессий (см. эталонный пример [`tests/integration/custom_storage_example.py`](../tests/integration/custom_storage_example.py) — `CustomDirectorySessionStore`) необходимо соблюдать следующие требования:

1. **Шифрование данных на диске:** использовать `lybkov_auth.storage.crypto.StorageCipher` (`AES-256-GCM` с `aad=session_id`), не хранить `access_token` / `refresh_token` / `id_token` в открытом JSON и выставлять права `0o600`.
2. **Единая блокировка всех операций:** `create`, `get`, `replace`, `delete`, `revoke_matching`, `begin_rotation`, `complete_rotation` и `abandon_rotation` должны выполняться под общей межпроцессной и внутрипроцессной блокировкой по `session_id` (с запретом symlink / `O_NOFOLLOW`).
3. **Атомарное изменение состояния:** обновлённая сессия и завершённое состояние ротации (`completed=True`, `completed_version`, `operation_status="completed"`) должны сохраняться одной атомарной операцией (одна запись файла через `mkstemp` + `fsync` + `os.replace`, либо одна транзакция БД / Lua-скрипт).
4. **Защита от устаревших и отозванных записей:**
   - проверять `sess.is_expired()` в `get` и `begin_rotation`;
   - сверять `refresh_token_digest(sess.tokens.refresh_token) == old_refresh_digest` в `begin_rotation` и `complete_rotation` (возвращать `RotationClaim(status="stale")` при расхождении);
   - в `complete_rotation` проверять наличие активной сессии и действующей аренды (`owner`, `not completed`, `lease_expires_at > now`); если сессия была удалена/отозвана, возвращать `False` и никогда не восстанавливать её.
5. **Корректное аварийное восстановление:** использовать `resolve_rotation_operation(...)` из `lybkov_auth.storage.interfaces`, чтобы при захвате истёкшей аренды после падения процесса сохранялись `operation_id`, `source_generation`, `protocol_version`, `binding_key_id` и увеличивался счётчик `attempts`.

## Шифрование файлов и состояния OAuth

`FileCredentialsStore` шифрует весь документ регистрации, а `FileSessionStore`
шифрует документ с сессиями и состоянием ротации. Для обоих обязателен отдельный
32-байтовый ключ. Путь, назначение данных и `namespace` включаются в данные
аутентификации. При использовании `AuthConfig.credentials_store` задайте
`storage_encryption_key`. Порядок переноса существующих файлов описан в
[инструкции миграции](MIGRATION.md).

`RedisPendingAuthorizationStore` и `AsyncRedisPendingAuthorizationStore`
требуют отдельного ключа для PKCE и состояния OAuth. Контекст шифрования
включает полный ключ Redis. SQLite, PostgreSQL, Django ORM и асинхронный
SQLAlchemy шифруют состояние OAuth, если задан `encryption_key`. При заданном
ключе чтение открытой записи отклоняется.


## SEC-03.10: независимый ключ Redis (частичная реализация этапа)

`RedisSessionStore` и `AsyncRedisSessionStore` требуют `encryption_key`:
32 исходных байта либо `SecretValue` со строгим стандартным Base64 этих байтов.
`client_secret` больше не служит источником ключа. Ротация OAuth credentials
не меняет ключ шифрования. Корректная длина не доказывает энтропию:
используйте криптографический генератор, например:

```python
from lybkov_auth.storage.crypto import generate_storage_key

key = generate_storage_key()
# Передайте key менеджеру секретов; при запуске получите его оттуда.
# Не выводите get_secret_value() и не сохраняйте ключ рядом с данными.
```

SDK не сохраняет сгенерированный ключ и не генерирует его при запуске хранилища.
Потеря ключа означает потерю возможности чтения. Для каждого приложения
используйте свой независимый ключ. Передавайте ключ из конфигурации менеджера
секретов через `SecretValue`; прямой интеграции с конкретным провайдером нет.

Текущий формат Redis sessions сохранён: JSON с `v` (версия сессии, **не ключа**),
`d` (digest refresh-токена), `n` (Base64 nonce), `c` (Base64 ciphertext и tag).
Для совместимости явный 32-байтный ключ по-прежнему обрабатывается SHA-256
перед AES-256-GCM. AAD включает только ID сессии. Этот формат ещё **не выполняет**
требования нового формата SEC-03.10 к версиям ключей и привязке приложения.
Ротация токенов не является ротацией ключей шифрования.

Namespace и отдельные ключи не заменяют права доступа к БД. Полная привязка
issuer/application/purpose/record в AAD и защита конфликтов namespace в этом
изменении не реализованы. До завершения этапа не считайте общую БД изолированной
согласно всем требованиям F63–F86.

## Redis deletion (0.5.3)

Sync and async stores remove `sess`, `rot`, and only the deleted session's members
from `sid`/`sub` in one Lua operation. Other members and their TTLs remain intact;
Redis removes an empty set automatically. The script compares the encrypted record
read before deletion and retries a concurrent update, at most 16 times. An invalid
index type is rejected before any mutation. An unreadable encrypted record raises
`StateError` and is preserved.

When `sess` is already missing, namespace-scoped `SCAN` finds candidate indexes;
the final removal is atomic and still checks that no session appeared meanwhile.
This path can cost proportionally to the number of indexes in that namespace.
No wire-format or key derivation changes are introduced by this deletion fix.

Refresh lease expiry fences the former owner. Takeover preserves `operation_id`,
so Refresh Recovery can retrieve an already rotated result after process failure.
Lease expiry is not a reason to delete the user session. Token TTL is unchanged.
