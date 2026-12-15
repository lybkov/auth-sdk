# Миграция между хранилищами (`STORAGE_MIGRATION.md`)

Функция `migrate_storage(source, target, *, dry_run=False, session_ids=None, verify=True)` переносит credentials и действующие сессии между любыми поддерживаемыми адаптерами (`FileCredentialsStore`, `RedisSessionStore`, `SQLiteStorage`, `PostgreSQLStorage`, `DjangoORMStorage`, `SQLAlchemyStorage`).

```python
from lybkov_auth.storage import SQLiteStorage, PostgreSQLStorage, migrate_storage

src = SQLiteStorage("./data/auth.sqlite3")
dst = PostgreSQLStorage("postgresql://auth:pass@localhost:5432/auth")
dst.migrate()

# 1. Dry-run
preview = migrate_storage(src, dst, dry_run=True)

# 2. Фактический перенос при остановленной записи/refresh
result = migrate_storage(src, dst, dry_run=False, verify=True)
```

- Не удаляет исходные данные до подтверждения верификации.
- Предотвращает одновременную эксплуатацию двух копий одного `refresh_token`.
- Идемпотентна при повторном запуске и безопасна после прерывания.
