# Registration Recovery 1.0 (`lybkov-auth` 0.5.0)

`lybkov-auth` 0.5.0 supports **Registration Recovery 1.0** (Auth Integration Contract `1.5`), allowing applications to recover cleanly from network timeouts, lost responses, and process restarts during Browser Connect Intent registration and credential exchange.

## Durable `RegistrationState`

Before sending `POST /api/v1/applications/register-requests/intents`, `RegistrationManager` / `AsyncRegistrationManager` atomically persists:
- `operation_id` (`uuid4().hex`)
- `request_hash` (`SHA-256` of canonical registration parameters via `compute_registration_request_hash`)
- `verification_method`, `return_to`, `state_hash`
- `last_attempt_at`, `last_error_code`, `recovery_status`

After `POST /intents` or `POST /intents/recovery`, `intent_id`, `authorize_url`, `expires_at`, `request_id`, and `status` are persisted in the configured `CredentialsStore`.

## Public Recovery API

Both `RegistrationManager` (sync) and `AsyncRegistrationManager` (async) provide:
- `prepare_connect_intent(..., force_new: bool = False) -> PreparedConnectionIntent`: persists `operation_id` + `request_hash` before sending `POST /intents` and reuses the same `operation_id` on retries/restarts when parameters match.
- `resume_registration(*, auto_exchange: bool = True, recovery_challenge_id: str | None = None) -> RegistrationStatus`: calls `POST /intents/recovery` with Ed25519 PoP (`operation_id`, `request_hash`), restores `intent_id`, `authorize_url`, `request_id`, and `status`, and completes credential exchange when approved.
- `get_registration_status(*, refresh: bool = False) -> RegistrationStatus`: returns local `RegistrationStatus` (or refreshes from Auth when `refresh=True`).
- `ensure_registered(..., recovery_challenge_id: str | None = None) -> ConnectionRequest`: automatically invokes `resume_registration()` when `operation_id` is present and credentials are not yet stored.
- `wait_for_approval(request_id: str | None = None, ..., recovery_challenge_id: str | None = None) -> ConnectionRequest`: can wait without a pre-known `request_id` by polling `resume_registration()` until owner confirmation.

## Lost `exchange-credentials` Response

If Auth already issued credentials (`status == "credentials_issued"` or `409 exchange_token_consumed`) but the client lost the response:
1. `ensure_registered()` / `resume_registration()` raises `RegistrationError(code="credentials_recovery_required", status_code=409)` and records `recovery_status="credentials_recovery_required"`.
2. Obtain a verified `purpose="recovery"` `challenge_id` for the application.
3. Call `ensure_registered(recovery_challenge_id=...)` or `resume_registration(recovery_challenge_id=...)` (which calls `POST /{request_id}/recover-exchange` followed by `POST /{request_id}/exchange-credentials`).

## Backwards Compatibility (Integration Contract 1.4)

If Auth does not advertise `auth_registration_recovery_supported: true` or returns `404` on `/intents/recovery`, the SDK raises `RegistrationError(code="registration_recovery_unsupported")` without simulating recovery.
