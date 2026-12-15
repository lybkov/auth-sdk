# Развёртывание (`DEPLOYMENT.md`)

- **Credentials:** храните через `FileCredentialsStore` (`chmod 0600`) или зашифрованную БД (`StorageCipher` / `encryption_key` из отдельного менеджера секретов, не в том же хранилище).
- **Сессии:** для multi-process/multi-instance используйте `RedisSessionStore` / `PostgreSQLStorage` / `SQLAlchemyStorage` / `DjangoORMStorage`. `InMemory*` не предназначены для production; `SQLiteStorage` — только для одного хоста.
- **Сетевая политика:** в production обязательны HTTPS, TLS-верификация и `cookie_secure=True`.
- **Таймауты:** для `POST /api/v1/access/validate` дедлайн ограничен `<= 1.5` с.
