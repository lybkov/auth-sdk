# Changelog

## 0.1.0 (2026-12-15)

Initial release of `lybkov-auth` (`lybkov_auth`) for Auth M4.1 (Integration Contract 1.3, API v1):

- Unified `AuthClient` (sync) and `AsyncAuthClient` (async) facades.
- Configuration via `AuthConfig` and `LYBKOV_AUTH_*` environment variables.
- OIDC Discovery, JWKS caching/rotation, and contract compatibility checking.
- Automatic application registration, App Requests, Browser Connect Intent, well-known challenges, Ed25519 PoP exchange, credential recovery, and two-phase key rotation.
- OAuth 2.0 / OIDC Authorization Code + PKCE `S256`, `state`/`nonce` validation, ID token verification, Refresh Token Rotation with distributed locking, revocation, introspection, RP-initiated logout, and Back-Channel Logout.
- Fail-closed online access validation (`POST /api/v1/access/validate`, 1.5s timeout), RBAC role/permission helpers (`owner_only` / `multi_user`), and WebSocket/SSE periodic guard (`<= 5s`).
- User profile (`UserInfo`), protected avatar fetching, and safe Auth profile URL generation.
- Data Deletion Contract 1.0 module (capability registration, signed JWT request verification, replay protection, idempotency, status reporting, readiness probe).
- Diagnostic Contract 1.0 module (auto/manual reporting, rate-limit compliance, well-known endpoint helper).
- Pluggable storage adapters: In-Memory, File (`0o600`, `flock`, `O_NOFOLLOW`, `fsync`), and dependency-free RESP2 Redis (AEAD-encrypted sessions, atomic Lua rotation/locks).
- Atomic, idempotent migration utilities from legacy `auth-sdk`.
