# Справочник API (`lybkov_auth`)

## Клиенты

- `AuthClient(config, *, credentials_store=None, session_store=None, pending_store=None, backchannel_store=None, data_deletion_store=None, lock=None, transport=None)`
- `AsyncAuthClient(...)`

### Атрибуты клиента

- `auth.discovery`: `get_discovery()`, `get_jwks()`, `verify_jwt(token)`, `check_compatibility()`
- `auth.registration`: `create_intent_challenge()`, `verify_intent_challenge()`, `prepare_connect_intent()`, `resume_registration()`, `get_registration_status()`, `poll_status()`, `wait_for_approval()`, `ensure_registered()`
- `RegistrationStatus`, `compute_registration_request_hash()` (Registration Recovery 1.0)
- `auth.credentials`: `load()`, `aload()`, `verify()`, `averify()`, `exchange_credentials()`, `recover_credentials()`
- `auth.oauth`: `create_authorization_url()`, `exchange_code()`, `refresh_tokens()`, `revoke_token()`, `introspect_token()`, `build_logout_url()`
- `auth.backchannel`: `process(logout_token, revoker)`
- `auth.access`: `validate(token, ...)`, `require(token, ...)`
- `auth.ws_guard`: `check_connect(token, ...)`, `check_active(token, ...)`, `monitor_loop(...)`
- `auth.sessions`: `create_session()`, `get_session()`, `authenticate()`, `cookies()`, `logout_local()`, `logout_global()`, `revoke_matching()`
- `auth.profile`: `get_profile(access_token)`, `get_avatar(access_token, ...)`, `build_profile_url()`
- `auth.data_deletion`: `register_handler()`, `register_capability()`, `handle_request()`, `report_status()`
- `auth.diagnostics`: `build_report()`, `send_report()`, `well_known_payload()`, `start_periodic()`
- `AsyncAuthClient.async_sync_state()`: асинхронная синхронизация состояния из `CredentialsStore` или `AsyncCredentialsStore`

## Адаптеры и хранилища

- `FastAPIAuth(config, *, ..., on_login=None, on_logout=None)`: BFF-роуты `/auth/*` (`return_to` + `prompt` в `/auth/login`), `require_user`, `optional_user`, `require_role`, `require_permission`, `require_all_permissions`, `accept_websocket`, `data_deletion_handler`.
- `AsyncSQLAlchemyStorage(session_factory, *, external_session=None, namespace="default", encryption_key=None)`: реализует `AsyncSessionStore`, `AsyncPendingAuthorizationStore`, `AsyncBackChannelOperationStore`, `AsyncDataDeletionStore`, `AsyncDistributedLock` и `credentials_store() -> AsyncSQLAlchemyCredentialsStore` (`AsyncCredentialsStore`) — совместимо с `asyncpg` и SQLite without `psycopg`.
- `AuthConfig(..., access_mode="multi_user" | "owner_only" | "owner-only")`: автоматическая нормализация `"owner-only"` → `"owner_only"`.

## Исключения (`lybkov_auth.exceptions`)

`AuthError` → `ConfigurationError`, `RegistrationError` (`RegistrationPendingError`), `CredentialsError`, `AuthenticationError` (`SessionExpiredError`, `SessionNotFoundError`, `SessionFixationError`, `SessionRotationUncertainError`, `TokenValidationError`, `BackChannelLogoutError`), `PermissionDeniedError` (`CSRFError`), `AuthUnavailableError` (`BackChannelUnavailableError`, `ResponseValidationError`), `RateLimitError`, `CompatibilityError`, `StorageError` (`StateConflictError`), `DataDeletionError`, `DiagnosticsError`, `OAuthFlowError` (`StateError`, `ReplayDetectedError`), `SessionRotationConflictError`.
