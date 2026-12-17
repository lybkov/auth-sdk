# Registration Recovery 1.1 (`lybkov-auth` 0.5.1)

`lybkov-auth` 0.5.1 supports **Registration Recovery 1.1** (Auth Integration Contract `1.6`), providing fully automatic server-to-server recovery of lost `exchange-credentials` responses without owner browser sessions or manual `recovery_challenge_id`.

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

## Lost `exchange-credentials` Response (Automatic Recovery 1.1)

If Auth already issued credentials (`status == "credentials_issued"` or `409 exchange_token_consumed`) and `auto_recovery_available` is `True`:
1. `ensure_registered()` / `resume_registration()` automatically calls `POST /api/v1/applications/register-requests/intents/recovery/credentials` signed with the original registration key (`operation_id`, `request_hash`, fresh `jti`).
2. Auth revokes the unacknowledged `ClientCredential` and returns fresh `{client_id, client_secret}`, which the SDK atomically persists.
3. No owner session, CSRF, or manual `recovery_challenge_id` is required (within the 15-minute window and 5-attempt limit while `last_used_at IS NULL`).

If automatic recovery is unavailable (`credentials_already_active`, `recovery_window_expired`, `recovery_limit_exceeded`, `access_revoked`, or Auth `1.5` / Recovery `1.0`), the SDK records `auto_recovery_available=False` and `auto_recovery_reason`, raising `RegistrationError` so the owner can complete manual `DomainVerificationChallenge` recovery (`ensure_registered(recovery_challenge_id=...)`).

## Backwards Compatibility (Integration Contract 1.4)

If Auth does not advertise `auth_registration_recovery_supported: true` or returns `404` on `/intents/recovery`, the SDK raises `RegistrationError(code="registration_recovery_unsupported")` without simulating recovery.
