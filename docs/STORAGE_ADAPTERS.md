# Адаптеры хранения (`lybkov_auth.storage`)

Бизнес-логика SDK полностью отделена от физического хранения через `Protocol`-интерфейсы (`storage.interfaces`).

## Доступные реализации (M5)

| Назначение | Memory (тесты) | File | Redis (production) |
|---|---|---|---|
| Credentials / Registration | `InMemoryCredentialsStore` | `FileCredentialsStore` | — |
| Sessions & Rotation | `InMemorySessionStore` / `Async*` | — | `RedisSessionStore` / `Async*` |
| OAuth Pending State | `InMemoryPendingAuthorizationStore` / `Async*` | — | `RedisPendingAuthorizationStore` / `Async*` |
| Back-Channel Logout | `InMemoryBackChannelStore` / `Async*` | — | `RedisBackChannelStore` / `Async*` |
| Distributed Locks | `InMemoryLock` / `Async*` | — | `RedisDistributedLock` / `Async*` |
| Data Deletion Receipts & Replay | `InMemoryDataDeletionStore` / `Async*` | — | `RedisDataDeletionStore` / `Async*` |

- `InMemory*` предназначены исключительно для тестов и однопроцессной разработки.
- `RedisSessionStore` / `AsyncRedisSessionStore` шифруют сессии `AES-GCM` (AEAD) и используют атомарные Lua-скрипты без внешних Redis-зависимостей.
- Пользовательские адаптеры подключаются передачей объекта, реализующего соответствующий `Protocol`, в `AuthClient(...)` / `AsyncAuthClient(...)`.
- ORM-адаптеры (PostgreSQL, SQLite, Django/SQLAlchemy) планируются на M6.
