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
