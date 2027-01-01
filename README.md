# lybkov-auth (`0.4.0`)

Universal Python SDK (`lybkov_auth`) for centralized Auth (`https://auth.lybkov.ru`, API `v1`, Integration Contract `1.4`, Refresh Recovery Contract `1.0`), with framework adapters (`FastAPI`, `Django`, `DRF`) and durable storage backends (`FileSessionStore`, `RedisSessionStore`, `PostgreSQLStorage`, `AsyncPostgreSQLStorage`, `SQLiteStorage`, `DjangoORMStorage`, `SQLAlchemyStorage`, `AsyncSQLAlchemyStorage`, plus `InMemorySessionStore` for local tests).

## 1. Installation (Private Repository)

```bash
# Core only (httpx + joserfc, zero web/DB framework dependencies)
pip install "lybkov-auth @ git+ssh://git@github.com/lybkov/auth-sdk.git@<commit-sha>"

# With optional adapters and storages
pip install "lybkov-auth[fastapi,redis] @ git+ssh://git@github.com/lybkov/auth-sdk.git@<commit-sha>"
pip install "lybkov-auth[django,drf,postgresql] @ git+ssh://git@github.com/lybkov/auth-sdk.git@<commit-sha>"
pip install "lybkov-auth[all] @ git+ssh://git@github.com/lybkov/auth-sdk.git@<commit-sha>"
```

## 2. Configuration (`AuthConfig`)

```python
from lybkov_auth import AuthClient, AuthConfig, FileSessionStore, SecretValue

config = AuthConfig(
    issuer="https://auth.lybkov.ru",  # gitleaks:allow
    application_slug="example-app",
    application_name="Example App",
    application_url="https://example.lybkov.ru",
    client_id="app_...",
    client_secret=SecretValue("..."),
    instance_private_jwk={"kty": "OKP", "crv": "Ed25519", "d": "...", "x": "..."},
    redirect_uri="https://example.lybkov.ru/auth/callback",
    scopes=("openid", "profile", "email", "offline_access"),
    access_timeout=1.5,  # Max 1.5s deadline for access validation (Fail Closed)
)
store = FileSessionStore("./sessions.json", encryption_key=b"<32-byte-key>")

with AuthClient(config, session_store=store) as auth:
    compat = auth.initialize()
```

Key configuration rules:
- `access_timeout <= 1.5` seconds (enforced by `AuthConfig`, Fail Closed on errors/timeouts).
- `verify_tls=True` and `cookie_secure=True` by default; SSRF and DNS-rebinding protections block private/loopback targets unless `allow_private_network=True` is explicitly set in development/testing.
- Sensitive fields (`client_secret`, `encryption_key`) use `SecretValue` and are redacted from `repr` and logs.

## 3. Application Registration & Ed25519 Key Management

1. Generate a persistent Ed25519 keypair once (`generate_instance_keypair()`) and store `private_jwk` securely (do **not** regenerate on every process restart).
2. Submit an application registration request (`auth.registration.register_or_load(...)`) or Browser Connect Intent (`auth.registration.prepare_connect_intent(...)`), passing `instance_public_key`.
3. After Owner approval in Auth, exchange credentials using Ed25519 PoP (`auth:app-credentials`); `client_id` and `client_secret` are persisted in your configured credential store (`FileCredentialStore`, `RedisCredentialStore`, `PostgreSQLStorage`, etc.).

## 4. OAuth 2.0 / OIDC Flow & Session Management

- **Login:** `url, pending = auth.oauth.begin_authorization(redirect_uri=...)` (PKCE S256 + `state` + `nonce`).
- **Callback:** `tokens = auth.oauth.exchange_code(code=..., state=..., redirect_uri=...)`.
- **Session validation:** `session, decision = auth.sessions.authenticate(session_id)` validates the access token within `1.5s`, refreshes transparently when needed, and enforces Fail Closed on revocation or invalid tokens.
- **Logout / Back-Channel Logout:** `auth.sessions.logout(...)` and back-channel logout JWT verification revoke local sessions immediately.

## 5. Refresh Recovery (`1.0`)

Refresh Recovery prevents token family loss if an application crashes or loses the HTTP response after Auth rotates a `refresh_token`:
- **Eligibility:** Enabled automatically for trusted confidential clients that **both** authenticate with `client_secret` **and** possess a registered Ed25519 key (`instance_private_jwk` / `instance_public_key`), when Discovery advertises `refresh_recovery_supported=true` and the session store guarantees durability (`supports_durable_refresh_recovery=True`).
- **Protocol:** SDK generates a CSPRNG `Idempotency-Key`, persists the pending operation (`RotationRecord`) before the HTTP call, and signs a single-use Ed25519 `X-Refresh-Recovery-Proof` (`typ="refresh-recovery-pop+jwt"`, bound to `client_id`, `idempotency_key`, `rth`, `jti`, `iat`/`exp`).
- **No unsafe fallback:** Once a Refresh Recovery `operation_id` is persisted, the SDK never falls back to legacy normal refresh (`SEC-12`). Clients without a registered Ed25519 key use standard `refresh_token` rotation (`HS256` is disallowed).
- **Custom Storage:** Implement `SessionStore` (or `AsyncSessionStore`) with `supports_durable_refresh_recovery = True`, `begin_rotation`, `complete_rotation`, and `abandon_rotation` using atomic compare-and-swap/fencing.

## 6. Framework Adapters (`FastAPI`, `Django`, `DRF`)

- **FastAPI:** `from lybkov_auth.adapters.fastapi import FastAPIAuth` -> `Depends(fauth.require_user)`, `fauth.require_permissions(...)`, `fauth.require_roles(...)` (uses `AsyncAuthClient` and async session stores such as `AsyncPostgreSQLStorage` or `AsyncSQLAlchemyStorage`).
- **Django:** `from lybkov_auth.adapters.django import AuthMiddleware, auth_required, permission_required` with `LYBKOV_AUTH` settings and `DjangoORMStorage`.
- **DRF:** `from lybkov_auth.adapters.drf import AuthAuthentication, IsAuthAuthenticated, HasAuthPermission`.
- See [docs/FASTAPI_INTEGRATION.md](docs/FASTAPI_INTEGRATION.md), [docs/DJANGO_INTEGRATION.md](docs/DJANGO_INTEGRATION.md), and [docs/DRF_INTEGRATION.md](docs/DRF_INTEGRATION.md).

## 7. Diagnostics, Data Deletion, Migration & Error Handling

- **Diagnostics:** `auth.diagnostics.send_report()` reports SDK health/version/metrics without leaking secrets or tokens.
- **Data Deletion:** `auth.data_deletion.register_capability(...)` and webhook handlers process signed deletion requests idempotently with receipts.
- **Migration (`0.2.1` / original `auth-sdk` -> `0.3.1`):** Existing `client_id`, `client_secret`, and `LocalSession` records are preserved; `token_generation` defaults to `1` for legacy sessions. `migrate_redis_sessions()` uses an owner-renewed Redis lock and atomic Lua moves (no re-import of deleted/revoked sessions).
- **Errors:** Transient `AuthUnavailableError` / `RateLimitError` preserve pending recovery operations with bounded exponential backoff + jitter; terminal `OAuthFlowError` / `SessionExpiredError` clean up the revoked local session.

Для файлового хранилища credentials задайте независимый ключ через

## 8. Proxy Configuration (`HTTP`, `HTTPS`, `SOCKS5`, `SOCKS5H`)

`AuthConfig` supports outbound routing through `http://`, `https://`, `socks5://`, and `socks5h://` proxies (with optional `user:pass` authentication). Because an outbound proxy delegates target DNS resolution, you must explicitly set `trust_proxy=True`:

```python
config = AuthConfig(
    issuer="https://auth.lybkov.ru",
    proxy="socks5h://user:pass@proxy.internal:1080",
    trust_proxy=True,
    # ...
)
```

- **`socks5://`**: resolves target hostnames locally before connecting to the SOCKS5 proxy.
- **`socks5h://`**: delegates target DNS resolution to the SOCKS5 proxy (`ATYP=0x03`).
- **Fail-closed:** On proxy authentication or connection errors, `AuthUnavailableError(reason="proxy_error")` is raised without falling back to a direct connection and without exposing proxy credentials in logs or exceptions.
`LYBKOV_AUTH_STORAGE_ENCRYPTION_KEY`. Для существующих файлов credentials
и сессий выполните [миграцию формата](docs/MIGRATION.md).
