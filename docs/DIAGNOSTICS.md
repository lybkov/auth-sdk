# Диагностический модуль (Diagnostic Contract 1.0)

Модуль `auth.diagnostics` интегрирован с Auth M4 (`POST /api/v1/applications/diagnostics/report`):

- **Автоматические метаданные:** `sdk` (`lybkov-auth`, `__version__`), `application_version`, `auth_api_version="v1"`, `integration_contract_version="1.4"`, `registration_contract_version="1.0"`, `data_deletion_contract_version`, `capabilities` (`credential_recovery`, `credential_rotation`, `data_deletion`, `diagnostics_endpoint`), `report_id` (UUID), монотонный `sequence`, `reported_at`.
- **Ограничение частоты:** соблюдает серверный лимит `>= 30` секунд между отчётами.
- **Устойчивость:** при недоступности диагностического API (`fail_silently=True` / фоновый режим) не нарушает работу авторизации и не накапливает бесконечную очередь.
- **Безопасность:** не передаёт секреты, токены, технические логи или персональные данные.
- **Well-Known:** `auth.diagnostics.well_known_payload()` формирует безопасный JSON для `/.well-known/auth-diagnostics`.
