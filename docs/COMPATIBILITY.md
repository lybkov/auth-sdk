# Совместимость (`COMPATIBILITY.md`)

| Компонент | Поддерживаемые версии |
|---|---|
| **Python** | `3.11`, `3.12`, `3.13`, `3.14` (проверено в CI) |
| **Auth API** | `v1` |
| **Integration Contract** | `1.4` (обратно совместим с `1.0–1.3`) |
| **Registration Contract** | `1.0` |
| **Data Deletion Contract** | `1.0` |
| **Diagnostic Contract** | `1.0` |
| **FastAPI** | `>= 0.115, < 1.0` |
| **Django** | `4.2 LTS`, `5.x` (`>= 4.2, < 6.2`) |
| **Django REST Framework** | `>= 3.15, < 4.0` |
| **PostgreSQL (`psycopg`)** | `>= 3.2` (опциональный extra `postgresql`) |
| **SQLAlchemy / `asyncpg`** | `>= 2.0, < 3.0` (extra `sqlalchemy`, без зависимости от `psycopg`) |

## Известные отложенные ограничения сервера Auth (`DEFERRED`)

До обновления сервера `lybkov/auth` остаются неподтверждёнными на действующем production Auth следующие проверки (SDK не ослабляет проверки безопасности для их обхода):

1. **Integration Contract `1.4` на стороне Auth (`DEFERRED`):** `diagnostics/service.py` на сервере Auth должен разрешать версию контракта `1.4` (текущий whitelist включает `1.0–1.3`).
2. **Проверка `owner_only` для роли `owner` приложения (`DEFERRED`):** `permissions/repository.py:can_access_application` на сервере Auth должен допускать владельца приложения (а не только глобального `superadmin`) в режиме `owner_only`.
