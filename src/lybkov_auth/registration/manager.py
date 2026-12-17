"""Automatic application registration, App Requests, and Browser Connect Intent."""

from __future__ import annotations

import asyncio
import inspect
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from typing import Any, Literal, cast
from uuid import uuid4

import httpx

from ..config import AuthConfig
from ..credentials.manager import AsyncCredentialsManager, CredentialsManager
from ..credentials.pop import (
    generate_instance_keypair,
    sign_intent_pop_assertion,
    sign_pop_assertion,
)
from ..exceptions import (
    RegistrationError,
    RegistrationPendingError,
    ResponseValidationError,
    error_from_status,
    extract_error_code,
)
from ..models.common import parse_datetime
from ..models.registration import (
    AppManifest,
    ChallengeInfo,
    ConnectionRequest,
    PreparedConnectionIntent,
    RegistrationState,
)
from ..storage.interfaces import (
    AsyncCredentialsStore,
    AsyncDistributedLock,
    CredentialsStore,
    DistributedLock,
)
from ..transport import AsyncTransport, SyncTransport, extract_correlation_id
from .manifest import build_manifest_from_config


def _parse_json(response: httpx.Response, *, context: str) -> dict[str, Any]:
    corr_id = extract_correlation_id(response)
    if response.status_code not in (200, 201, 202):
        payload: Any = None
        with suppress(ValueError):
            payload = response.json()
        code = extract_error_code(payload)
        if response.status_code in (400, 403, 404, 409, 422):
            raise RegistrationError(
                f"{context} failed ({code or response.status_code})",
                code=code or "registration_error",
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


def _parse_challenge(data: Mapping[str, Any]) -> ChallengeInfo:
    cid = data.get("challenge_id")
    if not isinstance(cid, str) or not cid:
        raise ResponseValidationError("Challenge response missing challenge_id")
    return ChallengeInfo(
        challenge_id=cid,
        app_id=str(data.get("app_id", "")),
        domain=str(data.get("domain", "")),
        method=str(data.get("method", "well_known")),
        challenge_token=(
            str(data["challenge_token"]) if isinstance(data.get("challenge_token"), str) else None
        ),
        expires_at=parse_datetime(data.get("expires_at")),
        verified_at=parse_datetime(data.get("verified_at")),
    )


def _parse_connection_request(data: Mapping[str, Any]) -> ConnectionRequest:
    req_id = data.get("request_id")
    if not isinstance(req_id, str) or not req_id:
        raise ResponseValidationError("Status response missing request_id")
    return ConnectionRequest(
        request_id=req_id,
        app_id=str(data.get("app_id", "")),
        status=str(data.get("status", "pending")),
        request_type=(
            str(data["request_type"]) if isinstance(data.get("request_type"), str) else None
        ),
        oauth_client_id=(
            str(data["oauth_client_id"]) if isinstance(data.get("oauth_client_id"), str) else None
        ),
        approved_scopes=tuple(str(s) for s in (data.get("approved_scopes") or ())),
        approved_permissions=tuple(str(p) for p in (data.get("approved_permissions") or ())),
        rejection_reason=(
            str(data["rejection_reason"]) if isinstance(data.get("rejection_reason"), str) else None
        ),
        exchange_expires_at=parse_datetime(data.get("exchange_expires_at")),
    )


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


class _RegistrationLogic:
    def __init__(self, config: AuthConfig, store: CredentialsStore | AsyncCredentialsStore) -> None:
        self.config = config
        self.store: Any = store

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    def _ensure_state_updater(
        self, app_id: str
    ) -> Callable[[RegistrationState | None], RegistrationState]:
        def _init(current: RegistrationState | None) -> RegistrationState:
            if current is not None and current.instance_private_jwk:
                return current
            priv, _ = generate_instance_keypair()
            if current is not None:
                current.instance_private_jwk = priv
                return current
            return RegistrationState(app_id=app_id, instance_private_jwk=priv)

        return _init

    def ensure_state_with_key(self, app_id: str) -> RegistrationState:
        return cast(RegistrationState, self.store.update(self._ensure_state_updater(app_id)))

    async def aensure_state_with_key(self, app_id: str) -> RegistrationState:
        return cast(
            RegistrationState,
            await _maybe_await(self.store.update(self._ensure_state_updater(app_id))),
        )

    def is_registered(self, state: RegistrationState | None) -> bool:
        if state is None or not state.client_id:
            return False
        if self.config.client_type == "confidential" and state.client_secret is None:
            return False
        return True

    def _record_status_updater(
        self, req: ConnectionRequest
    ) -> Callable[[RegistrationState | None], RegistrationState]:
        def _save(current: RegistrationState | None) -> RegistrationState:
            st = current or RegistrationState(app_id=req.app_id)
            st.request_id = req.request_id
            st.status = req.status
            if req.request_type:
                st.request_type = req.request_type
            if req.oauth_client_id:
                st.oauth_client_id = req.oauth_client_id
            if req.approved_scopes:
                st.approved_scopes = req.approved_scopes
            if req.approved_permissions:
                st.approved_permissions = req.approved_permissions
            return st

        return _save

    def record_status(self, req: ConnectionRequest) -> RegistrationState:
        return cast(RegistrationState, self.store.update(self._record_status_updater(req)))

    async def arecord_status(self, req: ConnectionRequest) -> RegistrationState:
        return cast(
            RegistrationState,
            await _maybe_await(self.store.update(self._record_status_updater(req))),
        )


class RegistrationManager:
    """Synchronous application registration and Browser Connect Intent manager."""

    def __init__(
        self,
        config: AuthConfig,
        store: CredentialsStore,
        transport: SyncTransport,
        credentials: CredentialsManager,
        *,
        lock: DistributedLock | None = None,
    ) -> None:
        self._logic = _RegistrationLogic(config, store)
        self._transport = transport
        self._credentials = credentials
        self._lock = lock

    def update_config(self, config: AuthConfig) -> None:
        self._logic.update_config(config)

    def create_intent_challenge(
        self,
        app_id: str,
        domain: str,
        *,
        purpose: Literal["registration", "recovery"] = "registration",
    ) -> ChallengeInfo:
        state = self._logic.ensure_state_with_key(app_id)
        url = (
            f"{self._logic.config.issuer}/api/v1/applications/register-requests/intents/challenges"
        )
        body = {
            "app_id": app_id,
            "domain": domain,
            "method": "well_known",
            "purpose": purpose,
            "instance_public_key": state.public_jwk(),
        }
        resp = self._transport.request("POST", url, context="Intent challenge", json=body)
        info = _parse_challenge(_parse_json(resp, context="Intent challenge"))

        def _save_challenge(current: RegistrationState | None) -> RegistrationState:
            st = current or state
            st.challenge_id = info.challenge_id
            return st

        self._logic.store.update(_save_challenge)
        return info

    def verify_intent_challenge(self, challenge_id: str) -> ChallengeInfo:
        url = (
            f"{self._logic.config.issuer}/api/v1/applications/register-requests"
            f"/intents/challenges/{challenge_id}/verify"
        )
        resp = self._transport.request("POST", url, context="Verify challenge")
        return _parse_challenge(_parse_json(resp, context="Verify challenge"))

    def prepare_connect_intent(
        self,
        manifest: AppManifest | None = None,
        *,
        verification_method: Literal["admin_manual", "well_known"] = "well_known",
        challenge_id: str | None = None,
        return_to: str | None = None,
        state: str | None = None,
    ) -> PreparedConnectionIntent:
        mf = manifest or build_manifest_from_config(self._logic.config)
        reg_state = self._logic.ensure_state_with_key(mf.app_id)
        effective_return_to = return_to or mf.redirect_uris[0]
        effective_challenge = challenge_id or reg_state.challenge_id
        pop = sign_intent_pop_assertion(
            reg_state.instance_private_jwk,
            app_id=mf.app_id,
            return_to=effective_return_to,
            state=state,
        )
        body: dict[str, Any] = {
            "manifest": mf.to_dict(),
            "verification_method": verification_method,
            "instance_public_key": reg_state.public_jwk(),
            "pop_assertion": pop,
            "return_to": effective_return_to,
        }
        if effective_challenge is not None:
            body["challenge_id"] = effective_challenge
        if state is not None:
            body["state"] = state
        url = f"{self._logic.config.issuer}/api/v1/applications/register-requests/intents"
        resp = self._transport.request("POST", url, context="Connect intent", json=body)
        data = _parse_json(resp, context="Connect intent")
        intent_id = data.get("intent_id")
        authorize_url = data.get("authorize_url")
        if not isinstance(intent_id, str) or not isinstance(authorize_url, str):
            raise ResponseValidationError(
                "Connect intent response missing intent_id or authorize_url"
            )
        return PreparedConnectionIntent(
            intent_id=intent_id,
            authorize_url=authorize_url,
            expires_at=parse_datetime(data.get("expires_at")),
        )

    def poll_status(self, request_id: str) -> ConnectionRequest:
        state = self._logic.store.load()
        if state is None or not state.instance_private_jwk:
            raise RegistrationError("Instance key not found for status check")
        assertion = sign_pop_assertion(
            state.instance_private_jwk,
            app_id=state.app_id,
            request_id=request_id,
            op="status",
        )
        url = (
            f"{self._logic.config.issuer}/api/v1/applications/register-requests/{request_id}/status"
        )
        resp = self._transport.request(
            "POST",
            url,
            context="Registration status",
            json={"assertion": assertion},
            idempotent=True,
        )
        req = _parse_connection_request(_parse_json(resp, context="Registration status"))
        self._logic.record_status(req)
        return req

    def wait_for_approval(
        self,
        request_id: str,
        *,
        timeout: float = 60.0,
        poll_interval: float = 2.0,
        auto_exchange: bool = True,
    ) -> ConnectionRequest:
        deadline = time.monotonic() + timeout
        while True:
            req = self.poll_status(request_id)
            if req.status in {"approved", "partially_approved"}:
                if auto_exchange:
                    state = cast(RegistrationState | None, self._logic.store.load())
                    if not self._logic.is_registered(state):
                        self._credentials.exchange_credentials(
                            request_id,
                            oauth_client_id=req.oauth_client_id,
                            challenge_id=state.challenge_id if state else None,
                        )
                return req
            if req.status in {"rejected", "cancelled", "expired"}:
                raise RegistrationError(
                    f"Registration request {req.status}",
                    code=f"registration_{req.status}",
                )
            if time.monotonic() >= deadline:
                raise RegistrationPendingError(
                    "Registration request is still pending owner approval",
                    code="registration_pending",
                )
            time.sleep(min(poll_interval, max(0.05, deadline - time.monotonic())))

    def ensure_registered(
        self,
        manifest: AppManifest | None = None,
        *,
        auto_exchange: bool = True,
    ) -> ConnectionRequest:
        """Check local credentials or complete pending approved registration.

        Uses distributed lock if configured to prevent duplicate concurrent registrations.
        """
        owner = str(uuid4())
        lock_key = (
            f"reg:{self._logic.config.application_slug or self._logic.config.effective_client_id}"
        )
        if self._lock is not None and not self._lock.acquire(lock_key, owner, 15.0):
            raise RegistrationPendingError("Concurrent registration in progress")
        try:
            state = cast(RegistrationState | None, self._logic.store.load())
            if self._logic.is_registered(state):
                assert state is not None
                return ConnectionRequest(
                    request_id=state.request_id or "",
                    app_id=state.app_id,
                    status="approved",
                    oauth_client_id=state.oauth_client_id,
                    approved_scopes=state.approved_scopes,
                    approved_permissions=state.approved_permissions,
                )
            if state is not None and state.request_id:
                req = self.poll_status(state.request_id)
                if req.status in {"approved", "partially_approved"}:
                    if auto_exchange:
                        self._credentials.exchange_credentials(
                            req.request_id,
                            oauth_client_id=req.oauth_client_id,
                            challenge_id=state.challenge_id,
                        )
                    return req
                if req.status in {"rejected", "cancelled", "expired"}:
                    raise RegistrationError(
                        f"Registration request {req.status}",
                        code=f"registration_{req.status}",
                    )
                raise RegistrationPendingError(
                    "Registration request is pending owner approval",
                    code="registration_pending",
                )
            mf = manifest or build_manifest_from_config(self._logic.config)
            self._logic.ensure_state_with_key(mf.app_id)
            raise RegistrationPendingError(
                "Application is not registered yet; initiate connect intent or app request",
                code="registration_required",
            )
        finally:
            if self._lock is not None:
                self._lock.release(lock_key, owner)


class AsyncRegistrationManager:
    """Asynchronous application registration and Browser Connect Intent manager."""

    def __init__(
        self,
        config: AuthConfig,
        store: CredentialsStore | AsyncCredentialsStore,
        transport: AsyncTransport,
        credentials: AsyncCredentialsManager,
        *,
        lock: AsyncDistributedLock | None = None,
    ) -> None:
        self._logic = _RegistrationLogic(config, store)
        self._transport = transport
        self._credentials = credentials
        self._lock = lock

    def update_config(self, config: AuthConfig) -> None:
        self._logic.update_config(config)

    async def create_intent_challenge(
        self,
        app_id: str,
        domain: str,
        *,
        purpose: Literal["registration", "recovery"] = "registration",
    ) -> ChallengeInfo:
        state = await self._logic.aensure_state_with_key(app_id)
        url = (
            f"{self._logic.config.issuer}/api/v1/applications/register-requests/intents/challenges"
        )
        body = {
            "app_id": app_id,
            "domain": domain,
            "method": "well_known",
            "purpose": purpose,
            "instance_public_key": state.public_jwk(),
        }
        resp = await self._transport.request("POST", url, context="Intent challenge", json=body)
        info = _parse_challenge(_parse_json(resp, context="Intent challenge"))

        def _save_challenge(current: RegistrationState | None) -> RegistrationState:
            st = current or state
            st.challenge_id = info.challenge_id
            return st

        await _maybe_await(self._logic.store.update(_save_challenge))
        return info

    async def verify_intent_challenge(self, challenge_id: str) -> ChallengeInfo:
        url = (
            f"{self._logic.config.issuer}/api/v1/applications/register-requests"
            f"/intents/challenges/{challenge_id}/verify"
        )
        resp = await self._transport.request("POST", url, context="Verify challenge")
        return _parse_challenge(_parse_json(resp, context="Verify challenge"))

    async def prepare_connect_intent(
        self,
        manifest: AppManifest | None = None,
        *,
        verification_method: Literal["admin_manual", "well_known"] = "well_known",
        challenge_id: str | None = None,
        return_to: str | None = None,
        state: str | None = None,
    ) -> PreparedConnectionIntent:
        mf = manifest or build_manifest_from_config(self._logic.config)
        reg_state = await self._logic.aensure_state_with_key(mf.app_id)
        effective_return_to = return_to or mf.redirect_uris[0]
        effective_challenge = challenge_id or reg_state.challenge_id
        pop = sign_intent_pop_assertion(
            reg_state.instance_private_jwk,
            app_id=mf.app_id,
            return_to=effective_return_to,
            state=state,
        )
        body: dict[str, Any] = {
            "manifest": mf.to_dict(),
            "verification_method": verification_method,
            "instance_public_key": reg_state.public_jwk(),
            "pop_assertion": pop,
            "return_to": effective_return_to,
        }
        if effective_challenge is not None:
            body["challenge_id"] = effective_challenge
        if state is not None:
            body["state"] = state
        url = f"{self._logic.config.issuer}/api/v1/applications/register-requests/intents"
        resp = await self._transport.request("POST", url, context="Connect intent", json=body)
        data = _parse_json(resp, context="Connect intent")
        intent_id = data.get("intent_id")
        authorize_url = data.get("authorize_url")
        if not isinstance(intent_id, str) or not isinstance(authorize_url, str):
            raise ResponseValidationError(
                "Connect intent response missing intent_id or authorize_url"
            )
        return PreparedConnectionIntent(
            intent_id=intent_id,
            authorize_url=authorize_url,
            expires_at=parse_datetime(data.get("expires_at")),
        )

    async def poll_status(self, request_id: str) -> ConnectionRequest:
        state = cast(RegistrationState | None, await _maybe_await(self._logic.store.load()))
        if state is None or not state.instance_private_jwk:
            raise RegistrationError("Instance key not found for status check")
        assertion = sign_pop_assertion(
            state.instance_private_jwk,
            app_id=state.app_id,
            request_id=request_id,
            op="status",
        )
        url = (
            f"{self._logic.config.issuer}/api/v1/applications/register-requests/{request_id}/status"
        )
        resp = await self._transport.request(
            "POST",
            url,
            context="Registration status",
            json={"assertion": assertion},
            idempotent=True,
        )
        req = _parse_connection_request(_parse_json(resp, context="Registration status"))
        await self._logic.arecord_status(req)
        return req

    async def wait_for_approval(
        self,
        request_id: str,
        *,
        timeout: float = 60.0,
        poll_interval: float = 2.0,
        auto_exchange: bool = True,
    ) -> ConnectionRequest:
        deadline = time.monotonic() + timeout
        while True:
            req = await self.poll_status(request_id)
            if req.status in {"approved", "partially_approved"}:
                if auto_exchange:
                    state = cast(
                        RegistrationState | None, await _maybe_await(self._logic.store.load())
                    )
                    if not self._logic.is_registered(state):
                        await self._credentials.exchange_credentials(
                            request_id,
                            oauth_client_id=req.oauth_client_id,
                            challenge_id=state.challenge_id if state else None,
                        )
                return req
            if req.status in {"rejected", "cancelled", "expired"}:
                raise RegistrationError(
                    f"Registration request {req.status}",
                    code=f"registration_{req.status}",
                )
            if time.monotonic() >= deadline:
                raise RegistrationPendingError(
                    "Registration request is still pending owner approval",
                    code="registration_pending",
                )
            await asyncio.sleep(min(poll_interval, max(0.05, deadline - time.monotonic())))

    async def ensure_registered(
        self,
        manifest: AppManifest | None = None,
        *,
        auto_exchange: bool = True,
    ) -> ConnectionRequest:
        owner = str(uuid4())
        lock_key = (
            f"reg:{self._logic.config.application_slug or self._logic.config.effective_client_id}"
        )
        if self._lock is not None and not await self._lock.acquire(lock_key, owner, 15.0):
            raise RegistrationPendingError("Concurrent registration in progress")
        try:
            state = cast(RegistrationState | None, await _maybe_await(self._logic.store.load()))
            if self._logic.is_registered(state):
                assert state is not None
                return ConnectionRequest(
                    request_id=state.request_id or "",
                    app_id=state.app_id,
                    status="approved",
                    oauth_client_id=state.oauth_client_id,
                    approved_scopes=state.approved_scopes,
                    approved_permissions=state.approved_permissions,
                )
            if state is not None and state.request_id:
                req = await self.poll_status(state.request_id)
                if req.status in {"approved", "partially_approved"}:
                    if auto_exchange:
                        await self._credentials.exchange_credentials(
                            req.request_id,
                            oauth_client_id=req.oauth_client_id,
                            challenge_id=state.challenge_id,
                        )
                    return req
                if req.status in {"rejected", "cancelled", "expired"}:
                    raise RegistrationError(
                        f"Registration request {req.status}",
                        code=f"registration_{req.status}",
                    )
                raise RegistrationPendingError(
                    "Registration request is pending owner approval",
                    code="registration_pending",
                )
            mf = manifest or build_manifest_from_config(self._logic.config)
            await self._logic.aensure_state_with_key(mf.app_id)
            raise RegistrationPendingError(
                "Application is not registered yet; initiate connect intent or app request",
                code="registration_required",
            )
        finally:
            if self._lock is not None:
                await self._lock.release(lock_key, owner)
