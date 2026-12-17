"""Credentials Manager for loading, exchange, recovery, two-phase rotation, and verification."""

from __future__ import annotations

import inspect
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import replace
from typing import Any, cast

import httpx

from ..config import AuthConfig, SecretValue
from ..exceptions import (
    AuthUnavailableError,
    CredentialsError,
    ResponseValidationError,
    error_from_status,
    extract_error_code,
)
from ..models.registration import ExchangedCredentials, RegistrationState
from ..storage.interfaces import AsyncCredentialsStore, CredentialsStore
from ..transport import AsyncTransport, SyncTransport, extract_correlation_id
from .pop import (
    generate_instance_keypair,
    jwk_thumbprint,
    public_jwk_from_private,
    sign_pop_assertion,
)


def apply_state_to_config(config: AuthConfig, state: RegistrationState) -> AuthConfig:
    """Return a new AuthConfig updated with persisted registration credentials."""
    updates: dict[str, Any] = {}
    is_public = config.client_type == "public" or config.token_endpoint_auth_method == "none"
    if state.client_id and (is_public or state.client_secret is not None):
        updates["client_id"] = state.client_id
    if state.client_secret is not None:
        updates["client_secret"] = state.client_secret
    if state.approved_scopes:
        updates["scopes"] = state.approved_scopes
    if state.instance_private_jwk is not None:
        updates["instance_private_jwk"] = state.instance_private_jwk
    if not updates:
        return config
    return replace(config, **updates)


def _parse_json(response: httpx.Response, *, context: str) -> dict[str, Any]:
    corr_id = extract_correlation_id(response)
    if response.status_code not in (200, 201):
        payload: Any = None
        with suppress(ValueError):
            payload = response.json()
        code = extract_error_code(payload)
        if response.status_code in (400, 401, 403, 404, 409, 422):
            raise CredentialsError(
                f"{context} failed ({code or response.status_code})",
                code=code or "credentials_error",
                status_code=response.status_code,
                correlation_id=corr_id,
            )
        raise error_from_status(response.status_code, payload, correlation_id=corr_id)
    try:
        data = response.json()
    except ValueError:
        raise ResponseValidationError(
            f"{context} returned non-JSON", correlation_id=corr_id
        ) from None
    if not isinstance(data, dict):
        raise ResponseValidationError(f"{context} returned invalid JSON", correlation_id=corr_id)
    return data


def _extract_exchanged(data: Mapping[str, Any]) -> ExchangedCredentials:
    client_id = data.get("client_id")
    if not isinstance(client_id, str) or not client_id:
        raise ResponseValidationError("Exchange response missing client_id")
    raw_secret = data.get("client_secret")
    secret = SecretValue(raw_secret) if isinstance(raw_secret, str) and raw_secret else None
    oauth_client_id = (
        str(data["oauth_client_id"]) if isinstance(data.get("oauth_client_id"), str) else None
    )
    client_type = str(data.get("client_type") or ("confidential" if secret else "public"))
    return ExchangedCredentials(
        client_id=client_id,
        client_secret=secret,
        oauth_client_id=oauth_client_id,
        client_type=client_type,
    )


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


class _CredentialsLogic:
    """Shared state and payload logic for sync and async CredentialsManager."""

    def __init__(
        self,
        config: AuthConfig,
        store: CredentialsStore | AsyncCredentialsStore,
        on_state_updated: Callable[[RegistrationState], None] | None = None,
    ) -> None:
        self.config = config
        self.store: Any = store
        self._on_state_updated = on_state_updated

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    def load_state(self) -> RegistrationState | None:
        res = self.store.load()
        if inspect.isawaitable(res):
            if hasattr(res, "close"):
                res.close()
            raise CredentialsError("Synchronous load() cannot be used with AsyncCredentialsStore")
        return cast(RegistrationState | None, res)

    async def aload_state(self) -> RegistrationState | None:
        return cast(RegistrationState | None, await _maybe_await(self.store.load()))

    def verify_credentials(self) -> bool:
        """Verify locally stored credentials without exposing secrets."""
        return self._check_state(self.load_state())

    async def averify_credentials(self) -> bool:
        """Verify locally stored credentials asynchronously without exposing secrets."""
        return self._check_state(await self.aload_state())

    def _check_state(self, state: RegistrationState | None) -> bool:
        if state is None or not state.client_id:
            return False
        if self.config.client_type == "confidential" and state.client_secret is None:
            return False
        return True

    def ensure_instance_key(self, app_id: str) -> RegistrationState:
        def _init(current: RegistrationState | None) -> RegistrationState:
            if current is not None and current.instance_private_jwk:
                return current
            priv, _ = generate_instance_keypair()
            if current is not None:
                current.instance_private_jwk = priv
                return current
            return RegistrationState(app_id=app_id, instance_private_jwk=priv)

        return cast(RegistrationState, self.store.update(_init))

    def build_exchange_body(
        self,
        state: RegistrationState,
        request_id: str,
        *,
        oauth_client_id: str | None = None,
        challenge_id: str | None = None,
    ) -> dict[str, Any]:
        cid = oauth_client_id or state.oauth_client_id or state.credentials_oauth_client_id
        assertion = sign_pop_assertion(
            state.instance_private_jwk,
            app_id=state.app_id,
            request_id=request_id,
            op="exchange",
            client_id=cid,
            challenge_id=challenge_id if challenge_id is not None else state.challenge_id,
        )
        return {"assertion": assertion}

    def _commit_exchanged_updater(
        self, request_id: str, exchanged: ExchangedCredentials
    ) -> Callable[[RegistrationState | None], RegistrationState]:
        def _save(current: RegistrationState | None) -> RegistrationState:
            if current is None:
                raise CredentialsError("Cannot commit credentials without registration state")
            current.request_id = request_id
            current.client_id = exchanged.client_id
            current.client_secret = exchanged.client_secret
            if exchanged.oauth_client_id:
                current.oauth_client_id = exchanged.oauth_client_id
                current.credentials_oauth_client_id = exchanged.oauth_client_id
            elif current.oauth_client_id:
                current.credentials_oauth_client_id = current.oauth_client_id
            current.status = "approved"
            current.authorize_url = None
            current.last_error_code = None
            if current.recovery_status:
                current.recovery_status = "recovered"
            return current

        return _save

    def commit_exchanged(
        self,
        request_id: str,
        exchanged: ExchangedCredentials,
    ) -> RegistrationState:
        updated = cast(
            RegistrationState,
            self.store.update(self._commit_exchanged_updater(request_id, exchanged)),
        )
        if self._on_state_updated is not None:
            self._on_state_updated(updated)
        return updated

    async def acommit_exchanged(
        self,
        request_id: str,
        exchanged: ExchangedCredentials,
    ) -> RegistrationState:
        updated = cast(
            RegistrationState,
            await _maybe_await(
                self.store.update(self._commit_exchanged_updater(request_id, exchanged))
            ),
        )
        if self._on_state_updated is not None:
            self._on_state_updated(updated)
        return updated

    def _prepare_key_rotation_updater(
        self,
    ) -> Callable[[RegistrationState | None], RegistrationState]:
        new_priv, _new_pub = generate_instance_keypair()

        def _stage(current: RegistrationState | None) -> RegistrationState:
            if current is None or not current.instance_private_jwk:
                raise CredentialsError("Cannot rotate key without existing instance key")
            if not current.pending_instance_private_jwk:
                current.pending_instance_private_jwk = new_priv
            return current

        return _stage

    def prepare_key_rotation(self) -> tuple[RegistrationState, dict[str, Any]]:
        """Persist pending_instance_private_jwk BEFORE sending recovery/rotation request."""
        staged = cast(RegistrationState, self.store.update(self._prepare_key_rotation_updater()))
        staged_pub = public_jwk_from_private(staged.pending_instance_private_jwk)
        return staged, staged_pub

    async def aprepare_key_rotation(self) -> tuple[RegistrationState, dict[str, Any]]:
        """Async variant of prepare_key_rotation."""
        staged = cast(
            RegistrationState,
            await _maybe_await(self.store.update(self._prepare_key_rotation_updater())),
        )
        staged_pub = public_jwk_from_private(staged.pending_instance_private_jwk)
        return staged, staged_pub

    def build_recovery_body(
        self,
        state: RegistrationState,
        request_id: str,
        challenge_id: str,
        *,
        new_public_jwk: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        cid = state.oauth_client_id or state.credentials_oauth_client_id
        thumbprint = jwk_thumbprint(new_public_jwk) if new_public_jwk is not None else None
        assertion = sign_pop_assertion(
            state.instance_private_jwk,
            app_id=state.app_id,
            request_id=request_id,
            op="recovery",
            client_id=cid,
            challenge_id=challenge_id,
            new_key_thumbprint=thumbprint,
        )
        body: dict[str, Any] = {
            "assertion": assertion,
            "challenge_id": challenge_id,
        }
        if new_public_jwk is not None and state.pending_instance_private_jwk:
            body["new_instance_public_key"] = new_public_jwk
            body["new_key_assertion"] = sign_pop_assertion(
                state.pending_instance_private_jwk,
                app_id=state.app_id,
                request_id=request_id,
                op="recovery",
                client_id=cid,
                challenge_id=challenge_id,
                new_key_thumbprint=thumbprint,
            )
        return body

    def _finalize_key_rotation_updater(
        self,
    ) -> Callable[[RegistrationState | None], RegistrationState]:
        def _promote(current: RegistrationState | None) -> RegistrationState:
            if current is None:
                raise CredentialsError("Missing registration state")
            if current.pending_instance_private_jwk:
                current.previous_instance_private_jwk = dict(current.instance_private_jwk)
                current.instance_private_jwk = dict(current.pending_instance_private_jwk)
                current.pending_instance_private_jwk = {}
            return current

        return _promote

    def finalize_key_rotation(self) -> RegistrationState:
        return cast(RegistrationState, self.store.update(self._finalize_key_rotation_updater()))

    async def afinalize_key_rotation(self) -> RegistrationState:
        return cast(
            RegistrationState,
            await _maybe_await(self.store.update(self._finalize_key_rotation_updater())),
        )


class CredentialsManager:
    """Synchronous Credentials Manager."""

    def __init__(
        self,
        config: AuthConfig,
        store: CredentialsStore,
        transport: SyncTransport,
        *,
        on_state_updated: Callable[[RegistrationState], None] | None = None,
    ) -> None:
        self._logic = _CredentialsLogic(config, store, on_state_updated=on_state_updated)
        self._transport = transport

    def update_config(self, config: AuthConfig) -> None:
        self._logic.update_config(config)

    def load(self) -> RegistrationState | None:
        return self._logic.load_state()

    def verify(self) -> bool:
        return self._logic.verify_credentials()

    def exchange_credentials(
        self,
        request_id: str,
        *,
        oauth_client_id: str | None = None,
        challenge_id: str | None = None,
    ) -> ExchangedCredentials:
        state = self._logic.load_state()
        if state is None or not state.instance_private_jwk:
            raise CredentialsError("Instance key not found for credential exchange")
        body = self._logic.build_exchange_body(
            state,
            request_id,
            oauth_client_id=oauth_client_id,
            challenge_id=challenge_id,
        )
        url = (
            f"{self._logic.config.issuer}/api/v1/applications/register-requests"
            f"/{request_id}/exchange-credentials"
        )
        response = self._transport.request(
            "POST",
            url,
            context="Credential exchange",
            json=body,
            idempotent=False,
        )
        data = _parse_json(response, context="Credential exchange")
        exchanged = _extract_exchanged(data)
        self._logic.commit_exchanged(request_id, exchanged)
        return exchanged

    def recover_credentials(
        self,
        request_id: str,
        challenge_id: str,
        *,
        rotate_key: bool = False,
    ) -> ExchangedCredentials:
        """Recover exchange window and fetch fresh credentials.

        Never deletes local credentials on transient Auth unavailability and never
        creates a new registration on failure.
        """
        state = self._logic.load_state()
        if state is None or not state.instance_private_jwk:
            raise CredentialsError("Instance key not found for credential recovery")

        new_pub: dict[str, Any] | None = None
        if rotate_key or state.pending_instance_private_jwk:
            state, new_pub = self._logic.prepare_key_rotation()

        body = self._logic.build_recovery_body(
            state,
            request_id,
            challenge_id,
            new_public_jwk=new_pub,
        )
        url = (
            f"{self._logic.config.issuer}/api/v1/applications/register-requests"
            f"/{request_id}/recover-exchange"
        )
        try:
            response = self._transport.request(
                "POST",
                url,
                context="Credential recovery",
                json=body,
                idempotent=False,
            )
            _parse_json(response, context="Credential recovery")
        except AuthUnavailableError:
            raise
        except CredentialsError as exc:
            # Crash recovery: if a previous attempt already promoted the key on Auth,
            # try signing recovery with pending_instance_private_jwk if present.
            if exc.status_code == 401 and state.pending_instance_private_jwk:
                promoted = self._logic.finalize_key_rotation()
                retry_body = self._logic.build_recovery_body(
                    promoted, request_id, challenge_id, new_public_jwk=None
                )
                retry_resp = self._transport.request(
                    "POST",
                    url,
                    context="Credential recovery",
                    json=retry_body,
                    idempotent=False,
                )
                _parse_json(retry_resp, context="Credential recovery")
                return self.exchange_credentials(request_id, challenge_id=challenge_id)
            raise

        if new_pub is not None:
            self._logic.finalize_key_rotation()

        return self.exchange_credentials(request_id, challenge_id=challenge_id)


class AsyncCredentialsManager:
    """Asynchronous Credentials Manager."""

    def __init__(
        self,
        config: AuthConfig,
        store: CredentialsStore | AsyncCredentialsStore,
        transport: AsyncTransport,
        *,
        on_state_updated: Callable[[RegistrationState], None] | None = None,
    ) -> None:
        self._logic = _CredentialsLogic(config, store, on_state_updated=on_state_updated)
        self._transport = transport

    def update_config(self, config: AuthConfig) -> None:
        self._logic.update_config(config)

    def load(self) -> RegistrationState | None:
        return self._logic.load_state()

    async def aload(self) -> RegistrationState | None:
        return await self._logic.aload_state()

    def verify(self) -> bool:
        return self._logic.verify_credentials()

    async def averify(self) -> bool:
        return await self._logic.averify_credentials()

    async def exchange_credentials(
        self,
        request_id: str,
        *,
        oauth_client_id: str | None = None,
        challenge_id: str | None = None,
    ) -> ExchangedCredentials:
        state = await self._logic.aload_state()
        if state is None or not state.instance_private_jwk:
            raise CredentialsError("Instance key not found for credential exchange")
        body = self._logic.build_exchange_body(
            state,
            request_id,
            oauth_client_id=oauth_client_id,
            challenge_id=challenge_id,
        )
        url = (
            f"{self._logic.config.issuer}/api/v1/applications/register-requests"
            f"/{request_id}/exchange-credentials"
        )
        response = await self._transport.request(
            "POST",
            url,
            context="Credential exchange",
            json=body,
            idempotent=False,
        )
        data = _parse_json(response, context="Credential exchange")
        exchanged = _extract_exchanged(data)
        await self._logic.acommit_exchanged(request_id, exchanged)
        return exchanged

    async def recover_credentials(
        self,
        request_id: str,
        challenge_id: str,
        *,
        rotate_key: bool = False,
    ) -> ExchangedCredentials:
        state = await self._logic.aload_state()
        if state is None or not state.instance_private_jwk:
            raise CredentialsError("Instance key not found for credential recovery")

        new_pub: dict[str, Any] | None = None
        if rotate_key or state.pending_instance_private_jwk:
            state, new_pub = await self._logic.aprepare_key_rotation()

        body = self._logic.build_recovery_body(
            state,
            request_id,
            challenge_id,
            new_public_jwk=new_pub,
        )
        url = (
            f"{self._logic.config.issuer}/api/v1/applications/register-requests"
            f"/{request_id}/recover-exchange"
        )
        try:
            response = await self._transport.request(
                "POST",
                url,
                context="Credential recovery",
                json=body,
                idempotent=False,
            )
            _parse_json(response, context="Credential recovery")
        except AuthUnavailableError:
            raise
        except CredentialsError as exc:
            if exc.status_code == 401 and state.pending_instance_private_jwk:
                promoted = await self._logic.afinalize_key_rotation()
                retry_body = self._logic.build_recovery_body(
                    promoted, request_id, challenge_id, new_public_jwk=None
                )
                retry_resp = await self._transport.request(
                    "POST",
                    url,
                    context="Credential recovery",
                    json=retry_body,
                    idempotent=False,
                )
                _parse_json(retry_resp, context="Credential recovery")
                return await self.exchange_credentials(request_id, challenge_id=challenge_id)
            raise

        if new_pub is not None:
            await self._logic.afinalize_key_rotation()

        return await self.exchange_credentials(request_id, challenge_id=challenge_id)
