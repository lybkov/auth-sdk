# Refresh Recovery в `lybkov-auth` SDK (0.3.0)

## 1. Обзор

Начиная с версии **0.3.0** (`Integration Contract 1.4`, `Refresh Recovery Contract 1.0`), `lybkov-auth` автоматически восстанавливает результат ротации `refresh_token` после аварийного завершения процесса (`SIGKILL` / `os._exit`), сетевых сбоев, таймаутов и HTTP `429`/`5xx` — **без необходимости ручного кода в приложении**.

## 2. Как это работает

1. Перед отправкой `POST /oauth/token` (`grant_type=refresh_token`) `SessionManager` / `AsyncSessionManager` проверяет:
   - поддержку сервером в Discovery (`refresh_recovery_supported: true`, `refresh_recovery_version: "1.0"`);
   - применимость к клиенту (только `confidential` клиенты с `client_secret`);
   - гарантии хранилища (`store.supports_durable_refresh_recovery == True`).
2. Создаётся криптографически случайный `operation_id` (`Idempotency-Key`) и **атомарно сохраняется** в постоянном хранилище (`RotationRecord`) **до** сетевого запроса.
3. При отправке запроса SDK добавляет заголовки:
   - `Idempotency-Key: <operation_id>`
   - `X-Refresh-Recovery-Proof: <jwt>` (подписанный `instance_private_jwk` по алгоритму `Ed25519`, одноразовый `jti`, `exp - iat <= 60s`; `HS256` fallback не поддерживается).
4. При сбое (краш процесса, сетевой таймаут, HTTP `429` с `Retry-After`, HTTP `5xx`) `operation_id` сохраняется в хранилище. Следующий запрос или перезапущенный процесс использует **тот же `operation_id`** и получает ранее сохранённый результат без повторной ротации.
5. Если восстановленный `access_token` уже истёк, SDK сначала атомарно сохраняет восстановленный `refresh_token` (`token_generation + 1`) и затем выполняет штатный refresh для нового поколения.

## 3. Требования к хранилищам

| Хранилище | `supports_durable_refresh_recovery` | Примечание |
|---|---|---|
| `FileSessionStore` | `True` | Атомарная запись `0600`, `fsync`, `flock` |
| `RedisSessionStore` / `AsyncRedisSessionStore` | `True` | Атомарные Lua-скрипты и fencing |
| `PostgreSQLStorage` / `AsyncPostgreSQLStorage` | `True` | Транзакции `FOR UPDATE` |
| `SQLiteStorage` | `True` (для файловых БД) | Транзакции `IMMEDIATE`, WAL |
| `DjangoORMStorage` | `True` | `transaction.atomic` + `select_for_update` |
| `SQLAlchemyStorage` / `AsyncSQLAlchemyStorage` | `True` | Транзакции `FOR UPDATE` |
| `InMemorySessionStore` / `AsyncInMemorySessionStore` | `False` по умолчанию | Не переживает перезапуск процесса (`allow_in_memory_recovery=True` только для тестов) |

## 4. Совместимость

- Со старым Auth (`M4.1`, без `refresh_recovery_supported`) SDK 0.3.0 автоматически работает по прежнему протоколу.
- Если операция Refresh Recovery уже начата (`operation_id` сохранён), SDK не переключает её на старый протокол после временной ошибки.
- Сессии, сохранённые в SDK `0.2.1` (без поля `token_generation`), загружаются автоматически со значением `token_generation = 1`.

`FileSessionStore` хранит сессии и записи ротации в одном шифрованном файле.
Перед обновлением остановите все процессы, использующие файл, и выполните
`migrate_legacy()` по [инструкции миграции](MIGRATION.md).
