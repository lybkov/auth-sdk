# Changelog

## 0.5.11 (2027-01-01) — AGY_M02_LIBRARY_UPGRADE (GAP-01)

- **SOCKS5 / SOCKS5H Proxy Support:** Added full support for `socks5://` and `socks5h://` (with optional `user:pass` authentication and remote DNS resolution for `socks5h://`) in `AuthConfig.proxy`, `PinnedSyncTransport`, and `PinnedAsyncTransport` via `httpcore.SOCKSProxy` / `httpcore.AsyncSOCKSProxy` (`httpx[socks]>=0.28,<1`).
- **SSRF & Credential Safety:** Added `validate_proxy_url()` in `lybkov_auth.transport.ssrf`, enforced `trust_proxy=True` before proxy DNS resolution, marked `AuthConfig.proxy` as `repr=False`, and classified `httpx.ProxyError` as `AuthUnavailableError(reason="proxy_error")` without leaking proxy credentials or falling back to direct connections.

## 0.5.9 (2026-12-29) — AUTH_SESSION_01 / AUTH_SESSION_01.1

- **Session Lifecycle (F01):** Removed the implicit 3600s cap (`DEFAULT_LOCAL_SESSION_TTL_SECONDS = 30 * 86400`); added `local_session_idle_ttl_seconds` and `LYBKOV_AUTH_LOCAL_SESSION_TTL_SECONDS` / `LYBKOV_AUTH_LOCAL_SESSION_IDLE_TTL_SECONDS` env support; implemented `_recompute_expiry()` bounded by `min(created_at + local_session_ttl_seconds, user.session_expires_at[, now + local_session_idle_ttl_seconds])`; synchronized `Set-Cookie` (session + CSRF) on refresh/expiry change in `FastAPIAuth`.
- **Access Validation Optimization & Security (F02 / R02):** Added `_AccessDecisionCache` (LRU + TTL + single-flight + `cache_metrics()` + invalidation on logout, revoke, backchannel logout, rotation, and 401). **Disabled by default (`access_cache_enabled = False`)** to guarantee 0s cross-process revocation propagation; single-flight remains enabled by default; `WebSocketSSEGuard`/`AsyncWebSocketSSEGuard` always bypass cache (`use_cache=False`).

## 0.5.8 (2026-12-28)

- **Mandatory Storage Encryption (SDK-02 F01):** Enforced 32-byte AEAD encryption keys (`require_storage_key`) across `PostgreSQLStorage`, `AsyncPostgreSQLStorage`, `SQLiteStorage`, `SQLAlchemyStorage`, `AsyncSQLAlchemyStorage`, and `DjangoORMStorage`; encrypted `InMemory*` stores at rest in RAM with ephemeral keys.
- **Centralized Key Management & Rotation (SDK-02 F02):** Added `StorageKeyRing`, `derive_storage_key`, `compute_key_id`, and `enc:v2:<kid>:<payload>` format with seamless decryption of `enc:v1` and rotated `previous_keys`.
- **Idempotent Encryption Migration (SDK-02 F03):** Added `migrate_storage_encryption`, `async_migrate_storage_encryption`, and `EncryptionMigrationResult` with format auto-detection, crash recovery, and post-migration verification.
- **Secret Redaction (SDK-02 F06):** Added `redact_secrets()` and applied it to `error_payload()`.

## 0.5.4 (2026-12-21)

- Exported `error_payload`, `error_to_http_status`, `validate_prompt`, and `validate_return_url` from the top-level `lybkov_auth` public API.
- Synchronized `_version.py` (`__version__`) and `AuthConfig.user_agent` with package version `0.5.4`.

## 0.5.3 (2026-12-20)

- Atomically remove Redis sessions, rotations and sid/sub references with version fencing; preserve other sessions and index TTLs.
- Clean stale references for missing sessions within the configured namespace.
- Bound deletion retries and reject malformed indexes before mutating data.
- Verify rotation takeover after a 30-second lease while preserving recovery operation identity.

- Restrict credential-bearing requests to the Auth issuer origin.
- Preserve validated permissions, roles and scopes when merging profiles.
- Bind FastAPI and Django OAuth callbacks to the initiating browser.
- Require encryption for file credentials and sessions and for Redis pending authorization.
- Bound persisted UserInfo claims and restrict protected avatars to raster content.
- Surface refresh token revocation errors after local logout.


## 0.5.1 (2026-12-17)

- **Registration Recovery 1.1 (Integration Contract 1.6):** Integrated `POST /api/v1/applications/register-requests/intents/recovery/credentials` and `auto_recovery_available` from `/intents/recovery` for fully automatic server-to-server credential recovery after lost `exchange-credentials` or `recovery/credentials` responses without owner browser sessions or manual `recovery_challenge_id`.
- **Diagnostics & State:** Added `auto_recovery_available` and `auto_recovery_reason` to `RegistrationState`, `RegistrationStatus`, and `DiagnosticReport.registration_diagnostics`; updated `integration_contract_version="1.6"` and `registration_recovery_contract_version="1.1"`.
- **Backwards Compatibility:** Preserved Auth `1.4`, `1.5` (Recovery `1.0`), and manual `recovery_challenge_id` fallback.

## 0.5.0 (2026-12-17)

- **Registration Recovery 1.0 (Integration Contract 1.5):** Added durable `operation_id`, `intent_id`, `authorize_url`, `request_hash`, `expires_at`, `verification_method`, `return_to`, `state_hash`, `last_attempt_at`, `last_error_code`, and `recovery_status` to `RegistrationState` (with seamless migration from SDK 0.4.0).
- **Idempotent Intent & Resume API:** `prepare_connect_intent()` persists `operation_id` and `request_hash` before sending `POST /intents`; added `resume_registration()` and `get_registration_status()` on `RegistrationManager` / `AsyncRegistrationManager`; `ensure_registered()` and `wait_for_approval()` automatically resume durable operations across network errors and restarts.
- **Lost Credentials Exchange Recovery:** Added `credentials_recovery_required` handling for `409 exchange_token_consumed` and `status == "credentials_issued"` with optional `recovery_challenge_id` recovery via `recover-exchange` -> `exchange-credentials`.
- **Discovery & Diagnostics:** Extended `CompatibilityReport` with `registration_recovery_supported` / `registration_recovery_version`, and integrated registration recovery diagnostics into `DiagnosticReport` and `well_known_payload()`.

## 0.4.0 (2026-12-17)

- **Integration Contract 1.4 & Version Sync:** Updated `SUPPORTED_INTEGRATION_CONTRACT_MINOR = 4`, aligned `DiagnosticsService` (`SDK_VERSION = __version__`, `integration_contract_version = "1.4"`) and `AuthConfig.user_agent` via single-source `_version.py`.
- **BFF `return_to` & `prompt` Support:** Persisted validated `return_to` inside `AuthorizationRequest` across OAuth redirects in `FastAPIAuth` and Django BFF views; added validated OIDC `prompt` (`none`, `login`, `consent`, `select_account`) forwarding and hardened `validate_return_url` against open-redirect vectors.
- **`asyncpg` / SQLAlchemy Async Full Storage:** Extended `AsyncSQLAlchemyStorage` to implement `AsyncSessionStore`, `AsyncPendingAuthorizationStore`, `AsyncBackChannelOperationStore`, `AsyncDataDeletionStore`, `AsyncDistributedLock`, and `AsyncSQLAlchemyCredentialsStore` (`AsyncCredentialsStore`) with SAVEPOINT-safe `IntegrityError` handling and no `psycopg` dependency.
- **Foundation Readiness:** Added `on_login` / `on_logout` lifecycle hooks on `FastAPIAuth` and normalized `access_mode="owner-only"` to `"owner_only"`.

## 0.3.3 (2026-12-16)

- **Migration decode adapter:** optional `decode_session(key, session_id, doc)` on `migrate_redis_sessions()` for app-specific legacy envelopes after built-in decoders; removed duplicate `undecryptable_sessions` field declaration.

## 0.3.2 (2026-12-16)

- **Migration undecryptable safety:** `migrate_redis_sessions()` preserves undecryptable source keys (does not import them), deletes only expired sessions, and withholds the done marker while undecryptable records remain. Adds `undecryptable_sessions` on `RedisMigrationResult`.
- **User menu contract:** `user_menu_dict()` exposes display name, role, avatar URL, and edit-profile URL for UI shells without coupling to OrbitUI.

## 0.3.1 (2026-12-16)

- **Safe Redis session migration (M6.3.6):** `migrate_redis_sessions()` acquires an inter-process Redis lock, renews it as the owner, and performs atomic lock-checked Lua moves that delete source keys after transfer so deleted/revoked sessions are not re-imported. Crash recovery via lock TTL; permanent done marker when source is empty. Public API remains backward compatible (`lock_busy` / `lock_lost` / `already_done` defaults; optional `lock_ttl_sec`).

## 0.3.0 (2026-12-15)

- **Refresh Recovery 1.0 (Integration Contract 1.4):** Automatic idempotent refresh token recovery across process crashes (`SIGKILL` / `os._exit`), timeouts, and HTTP `429`/`5xx` using `Idempotency-Key` and single-use `X-Refresh-Recovery-Proof` (`Ed25519` / `HS256`).
- **Storage Durability & Fencing:** Added `FileSessionStore` and extended `RedisSessionStore`, `PostgreSQLStorage`, `SQLiteStorage`, `DjangoORMStorage`, and `SQLAlchemyStorage` (Sync & Async) with persistent `operation_id` preservation across expired leases and deadlock-free `sessions -> rotations` lock ordering; `InMemorySessionStore` explicitly marks `supports_durable_refresh_recovery = False` by default.
- **M6.2 Stabilization:** Pinned real Auth M6.3 deployment in CI, expanded `validate_reports.py` negative checks, and verified end-to-end crash recovery against live Auth M6.3 + PostgreSQL + Redis.

## 0.2.1 (2026-12-15)

- **NET-01:** Unified monotonic wall-clock deadline across DNS resolution, TCP connect, TLS handshake, headers, and streaming body (`<= 1.5s` for Access Validation), with non-blocking async DNS and bounded DNS worker pool.
- **NET-02:** Replaced private `httpx` `_pool._network_backend` access with public `httpcore.ConnectionPool`/`AsyncConnectionPool` transports (`PinnedSyncTransport`, `PinnedAsyncTransport`).
- **SEC-01:** Enforced `trust_proxy=True` requirement when HTTP proxy delegates target DNS resolution.
- **Verification:** Verified concurrent OAuth refresh, crash recovery, WebSocket/SSE lifecycle, Django/DRF/FastAPI, all storage adapters, and legacy `auth_sdk` migration against real Auth M4.1 + PostgreSQL 16 + Redis 7.

## 0.2.0 (2026-12-15)

Unified M5.1 stabilization & M6 adapters release:

### M5.1 Stabilization
- **SEC-01:** IP-pinned `httpcore` sync/async network backends (`SSRFPinnedSyncBackend`, `SSRFPinnedAsyncBackend`) preventing DNS rebinding TOCTOU while preserving TLS SNI and certificate verification; proxy SSRF validation and `allowed_local_hosts`.
- **SEC-02:** Streaming response size enforcement (`Content-Length`, wire bytes, and decompressed bytes) aborting oversized/chunked/gzip-bomb responses immediately without full memory buffering.
- **NET-01:** Explicit `connect`, `read`, `write`, `pool` timeouts and overall wall-clock operation deadlines (`<= 1.5s` for `AccessValidator`, non-blocking async DNS via `loop.getaddrinfo`).
- **NET-02:** Upstream HTTP `429` mapped to Fail-Closed `503` (`RateLimitError(AuthUnavailableError)`) preserving local sessions.
- **Concurrency:** Expired Redis rotation lease takeover in `_LUA_BEGIN_ROTATION` and multiprocess crash/fencing tests.

### M6 Adapters & Storage
- **Optional Extras:** `fastapi`, `django`, `drf`, `redis`, `postgresql`, `sqlalchemy`, `all` keeping Core dependency-free.
- **Framework Adapters:** `FastAPIAuth` (lifespan, middleware, `require_user`/`require_permission`/`require_role`, BFF `/auth/*` routes, WebSocket/SSE guard), Django (`AuthMiddleware` WSGI/ASGI, `AuthBackend`, decorators, CBV mixin, URLConf), DRF (`AuthAuthentication`, `IsAuthAuthenticated`, `HasAuthPermission`, `HasAuthRole`, `auth_exception_handler`).
- **Storage Adapters:** `PostgreSQLStorage` / `AsyncPostgreSQLStorage` (`psycopg` 3), `SQLiteStorage` (WAL + `BEGIN IMMEDIATE`), `DjangoORMStorage` (models + migrations + db alias), `SQLAlchemyStorage` / `AsyncSQLAlchemyStorage` (Alembic metadata, external transaction safety), `StorageCipher` (AES-GCM), and universal `migrate_storage()`.

## 0.1.0 (2026-12-15)

Initial Core release of `lybkov-auth`.
