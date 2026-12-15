# Конфигурация (`AuthConfig`)

`AuthConfig` — неизменяемый (`frozen=True`) dataclass с валидацией при создании.

## Основные параметры

| Параметр | Тип | По умолчанию | Описание |
|---|---|---|---|
| `issuer` | `str` | `https://auth.lybkov.ru` | Базовый URL Auth (HTTPS обязателен вне localhost) |
| `application_slug` | `str \| None` | `None` | Идентификатор приложения (`app_id`) |
| `application_name` | `str \| None` | `None` | Отображаемое название |
| `application_url` | `str \| None` | `None` | Базовый URL приложения |
| `application_version` | `str \| None` | `None` | Версия приложения для диагностики |
| `client_id` | `str \| None` | `None` | OAuth `client_id` (или `None` до регистрации) |
| `client_secret` | `SecretValue \| None` | `None` | OAuth `client_secret` (маскируется в `repr`/`str`) |
| `client_type` | `"confidential" \| "public"` | `"confidential"` | Тип OAuth-клиента |
| `redirect_uri` | `str \| None` | `None` | OAuth callback URI |
| `post_logout_redirect_uri` | `str \| None` | `None` | URI возврата после глобального выхода |
| `backchannel_logout_uri` | `str \| None` | `None` | Endpoint для Back-Channel Logout |
| `data_deletion_handler_uri` | `str \| None` | `None` | Endpoint приёма запросов удаления данных |
| `scopes` | `tuple[str, ...]` | `("openid", "profile")` | Запрашиваемые OAuth scopes |
| `access_mode` | `"owner_only" \| "multi_user"` | `"multi_user"` | Режим доступа приложения |
| `credentials_store` | `str \| Path \| None` | `None` | Путь к файлу credentials (`FileCredentialsStore`) |
| `session_store` | `str \| None` | `None` | URL Redis (`redis://` / `rediss://`) для сессий |
| `diagnostics_enabled` | `bool` | `True` | Включение диагностических отчётов |
| `diagnostics_interval` | `float` | `300.0` | Интервал отправки (`>= 30.0` с) |
| `timeout` | `float` | `5.0` | Таймаут общих запросов Auth (`<= 30.0` с) |
| `access_timeout` | `float` | `1.5` | Таймаут `POST /api/v1/access/validate` (`<= 1.5` с) |
| `proxy` | `str \| None` | `None` | Опциональный HTTP-прокси |

## Загрузка из переменных окружения

```python
config = AuthConfig.from_env(prefix="LYBKOV_AUTH_")
```

Переменные: `LYBKOV_AUTH_ISSUER`, `LYBKOV_AUTH_APPLICATION_SLUG`, `LYBKOV_AUTH_APPLICATION_NAME`, `LYBKOV_AUTH_APPLICATION_URL`, `LYBKOV_AUTH_APPLICATION_VERSION`, `LYBKOV_AUTH_CLIENT_ID`, `LYBKOV_AUTH_CLIENT_SECRET`, `LYBKOV_AUTH_CLIENT_TYPE`, `LYBKOV_AUTH_REDIRECT_URI`, `LYBKOV_AUTH_POST_LOGOUT_REDIRECT_URI`, `LYBKOV_AUTH_BACKCHANNEL_LOGOUT_URI`, `LYBKOV_AUTH_DATA_DELETION_HANDLER_URI`, `LYBKOV_AUTH_SCOPES`, `LYBKOV_AUTH_ACCESS_MODE`, `LYBKOV_AUTH_CREDENTIALS_STORE`, `LYBKOV_AUTH_SESSION_STORE`, `LYBKOV_AUTH_DIAGNOSTICS_ENABLED`, `LYBKOV_AUTH_DIAGNOSTICS_INTERVAL`, `LYBKOV_AUTH_TIMEOUT`, `LYBKOV_AUTH_ACCESS_TIMEOUT`, `LYBKOV_AUTH_PROXY`.
