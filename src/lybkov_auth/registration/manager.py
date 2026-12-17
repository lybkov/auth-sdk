"""Automatic application registration, App Requests, and Browser Connect Intent."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from datetime import datetime
from typing import Any, Literal, cast
from uuid import uuid4

import httpx

from ..config import AuthConfig
from ..credentials.manager import AsyncCredentialsManager, CredentialsManager, _extract_exchanged
from ..credentials.pop import (
    compute_registration_request_hash,
    generate_instance_keypair,
    sign_intent_pop_assertion,
    sign_pop_assertion,
)
from ..exceptions import (
    AuthError,
    CredentialsError,
    RegistrationError,
    RegistrationPendingError,
    ResponseValidationError,
    error_from_status,
    extract_error_code,
)
from ..models.common import parse_datetime, utcnow
from ..models.registration import (
    AppManifest,
    ChallengeInfo,
    ConnectionRequest,
    PreparedConnectionIntent,
    RegistrationState,
    RegistrationStatus,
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
        if response.status_code in (400, 403, 404, 409, 410, 422):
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
        self.contract_supported: bool | None = None
        self.contract_version: str | None = None

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    def set_contract_support(
        self, supported: bool | None, version: str | None = None
    ) -> None:
        self.contract_supported = supported
        self.contract_version = version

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

    def prepare_operation_updater(
        self,
        mf: AppManifest,
        verification_method: str,
        challenge_id: str | None,
        return_to: str,
        state: str | None,
        *,
        force_new: bool = False,
    ) -> Callable[[RegistrationState | None], RegistrationState]:
        manifest_dict = mf.to_dict()
        req_hash = compute_registration_request_hash(
            manifest=manifest_dict,
            verification_method=verification_method,
            challenge_id=challenge_id,
            oauth_client_id=None,
            return_to=return_to,
            state=state,
        )
        st_hash = hashlib.sha256(state.encode("utf-8")).hexdigest() if state is not None else None

        def _prepare(current: RegistrationState | None) -> RegistrationState:
            st = current or RegistrationState(app_id=mf.app_id)
            if not st.instance_private_jwk:
                priv, _ = generate_instance_keypair()
                st.instance_private_jwk = priv
            reuse = (
                not force_new
                and st.operation_id is not None
                and st.request_hash == req_hash
                and st.status not in {"rejected", "cancelled", "expired"}
            )
            if not reuse:
                st.operation_id = uuid4().hex
                st.request_hash = req_hash
                st.intent_id = None
                st.authorize_url = None
                st.expires_at = None
                st.request_id = None
                st.status = "preparing"
            st.verification_method = verification_method
            st.return_to = return_to
            st.state_hash = st_hash
            st.last_attempt_at = utcnow()
            st.last_error_code = None
            return st

        return _prepare

    def build_intent_body(
        self,
        reg_state: RegistrationState,
        mf: AppManifest,
        verification_method: str,
        challenge_id: str | None,
        return_to: str,
        state: str | None,
    ) -> dict[str, Any]:
        pop = sign_intent_pop_assertion(
            reg_state.instance_private_jwk,
            app_id=mf.app_id,
            return_to=return_to,
            state=state,
            state_hash=reg_state.state_hash,
            operation_id=reg_state.operation_id,
            request_hash=reg_state.request_hash,
        )
        body: dict[str, Any] = {
            "manifest": mf.to_dict(),
            "verification_method": verification_method,
            "instance_public_key": reg_state.public_jwk(),
            "pop_assertion": pop,
            "return_to": return_to,
            "operation_id": reg_state.operation_id,
        }
        if challenge_id is not None:
            body["challenge_id"] = challenge_id
        if state is not None:
            body["state"] = state
        return body

    def record_intent_updater(
        self,
        app_id: str,
        intent_id: str,
        authorize_url: str,
        expires_at: datetime | None,
    ) -> Callable[[RegistrationState | None], RegistrationState]:
        def _save(current: RegistrationState | None) -> RegistrationState:
            st = current or RegistrationState(app_id=app_id)
            st.intent_id = intent_id
            st.authorize_url = authorize_url
            st.expires_at = expires_at
            st.status = "awaiting_confirmation"
            st.last_error_code = None
            return st

        return _save

    def record_error_updater(
        self,
        app_id: str,
        code: str | None,
        *,
        recovery_status: str | None = None,
    ) -> Callable[[RegistrationState | None], RegistrationState]:
        def _save(current: RegistrationState | None) -> RegistrationState:
            st = current or RegistrationState(app_id=app_id)
            st.last_attempt_at = utcnow()
            st.last_error_code = code
            if recovery_status is not None:
                st.recovery_status = recovery_status
            return st

        return _save

    def build_recovery_body(self, state: RegistrationState) -> dict[str, Any]:
        assertion = sign_intent_pop_assertion(
            state.instance_private_jwk,
            app_id=state.app_id,
            return_to=state.return_to,
            state_hash=state.state_hash,
            operation_id=state.operation_id,
            request_hash=state.request_hash,
        )
        return {
            "app_id": state.app_id,
            "operation_id": state.operation_id,
            "assertion": assertion,
        }

    def apply_recovery_updater(
        self, app_id: str, data: Mapping[str, Any]
    ) -> Callable[[RegistrationState | None], RegistrationState]:
        def _save(current: RegistrationState | None) -> RegistrationState:
            st = current or RegistrationState(app_id=app_id)
            if isinstance(data.get("intent_id"), str):
                st.intent_id = data["intent_id"]
            if isinstance(data.get("request_id"), str):
                st.request_id = data["request_id"]
            if isinstance(data.get("status"), str):
                st.status = data["status"]
            if isinstance(data.get("request_hash"), str):
                st.request_hash = data["request_hash"]
            parsed_exp = parse_datetime(data.get("expires_at"))
            if parsed_exp is not None:
                st.expires_at = parsed_exp
            auth_url = data.get("authorize_url")
            st.authorize_url = auth_url if isinstance(auth_url, str) and auth_url else None
            st.recovery_status = "recovered"
            st.last_attempt_at = utcnow()
            if isinstance(data.get("auto_recovery_available"), bool):
                st.auto_recovery_available = data["auto_recovery_available"]
                if st.auto_recovery_available:
                    st.auto_recovery_reason = None
                    st.last_error_code = None
            elif st.auto_recovery_available is not False:
                st.last_error_code = None
            return st

        return _save

    def status_from_state(
        self, state: RegistrationState | None, *, fallback_app_id: str = ""
    ) -> RegistrationStatus:
        if state is None:
            return RegistrationStatus(app_id=fallback_app_id, status="unregistered")
        if self.is_registered(state):
            return RegistrationStatus(
                app_id=state.app_id,
                status="registered",
                operation_id=state.operation_id,
                intent_id=state.intent_id,
                request_id=state.request_id,
                authorize_url=None,
                expires_at=state.expires_at,
                request_hash=state.request_hash,
                oauth_client_id=state.oauth_client_id,
                requires_owner_confirmation=False,
                is_registered=True,
            )
        st_name = state.status or (
            "awaiting_confirmation" if state.intent_id else "unregistered"
        )
        return RegistrationStatus(
            app_id=state.app_id,
            status=st_name,
            operation_id=state.operation_id,
            intent_id=state.intent_id,
            request_id=state.request_id,
            authorize_url=state.authorize_url if st_name == "awaiting_confirmation" else None,
            expires_at=state.expires_at,
            request_hash=state.request_hash,
            oauth_client_id=state.oauth_client_id,
            requires_owner_confirmation=(st_name == "awaiting_confirmation"),
            is_registered=False,
            auto_recovery_available=state.auto_recovery_available,
            auto_recovery_reason=state.auto_recovery_reason,
        )

    def diagnostic_snapshot(self, state: RegistrationState | None) -> dict[str, Any]:
        status = self.status_from_state(
            state, fallback_app_id=self.config.application_slug or ""
        )
        return {
            "stage": status.status,
            "contract_available": self.contract_supported,
            "registration_recovery_version": self.contract_version,
            "auto_recovery_available": status.auto_recovery_available,
            "auto_recovery_reason": status.auto_recovery_reason,
            "requires_owner_confirmation": status.requires_owner_confirmation,
            "recovery_status": state.recovery_status if state else None,
            "last_attempt_at": (
                state.last_attempt_at.isoformat() if state and state.last_attempt_at else None
            ),
            "last_error_code": state.last_error_code if state else None,
        }

    def record_auto_recovery_updater(
        self,
        app_id: str,
        *,
        available: bool,
        reason: str | None,
        recovery_status: str,
        error_code: str | None,
    ) -> Callable[[RegistrationState | None], RegistrationState]:
        def _save(current: RegistrationState | None) -> RegistrationState:
            st = current or RegistrationState(app_id=app_id)
            st.auto_recovery_available = available
            st.auto_recovery_reason = reason
            st.recovery_status = recovery_status
            st.last_error_code = error_code
            st.last_attempt_at = utcnow()
            return st

        return _save

    def connection_request_from_state(
        self, state: RegistrationState, *, status: str | None = None
    ) -> ConnectionRequest:
        return ConnectionRequest(
            request_id=state.request_id or "",
            app_id=state.app_id,
            status=status or state.status or "approved",
            request_type=state.request_type,
            oauth_client_id=state.oauth_client_id,
            approved_scopes=state.approved_scopes,
            approved_permissions=state.approved_permissions,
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

    def set_contract_support(
        self, supported: bool | None, version: str | None = None
    ) -> None:
        self._logic.set_contract_support(supported, version)

    def get_diagnostic_snapshot(self) -> dict[str, Any]:
        state = cast(RegistrationState | None, self._logic.store.load())
        return self._logic.diagnostic_snapshot(state)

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
        force_new: bool = False,
    ) -> PreparedConnectionIntent:
        mf = manifest or build_manifest_from_config(self._logic.config)
        effective_return_to = return_to or mf.redirect_uris[0]
        existing = cast(RegistrationState | None, self._logic.store.load())
        effective_challenge = challenge_id or (existing.challenge_id if existing else None)
        reg_state = cast(
            RegistrationState,
            self._logic.store.update(
                self._logic.prepare_operation_updater(
                    mf,
                    verification_method,
                    effective_challenge,
                    effective_return_to,
                    state,
                    force_new=force_new,
                )
            ),
        )
        body = self._logic.build_intent_body(
            reg_state, mf, verification_method, effective_challenge, effective_return_to, state
        )
        url = f"{self._logic.config.issuer}/api/v1/applications/register-requests/intents"
        try:
            resp = self._transport.request(
                "POST", url, context="Connect intent", json=body, idempotent=True
            )
            data = _parse_json(resp, context="Connect intent")
        except AuthError as exc:
            self._logic.store.update(self._logic.record_error_updater(mf.app_id, exc.code))
            raise
        intent_id = data.get("intent_id")
        authorize_url = data.get("authorize_url")
        if not isinstance(intent_id, str) or not isinstance(authorize_url, str):
            raise ResponseValidationError(
                "Connect intent response missing intent_id or authorize_url"
            )
        expires_at = parse_datetime(data.get("expires_at"))
        self._logic.store.update(
            self._logic.record_intent_updater(mf.app_id, intent_id, authorize_url, expires_at)
        )
        return PreparedConnectionIntent(
            intent_id=intent_id,
            authorize_url=authorize_url,
            expires_at=expires_at,
            operation_id=reg_state.operation_id,
        )

    def get_registration_status(self, *, refresh: bool = False) -> RegistrationStatus:
        state = cast(RegistrationState | None, self._logic.store.load())
        if not refresh:
            return self._logic.status_from_state(
                state, fallback_app_id=self._logic.config.application_slug or ""
            )
        return self.resume_registration(auto_exchange=False)

    def _auto_recover_credentials(
        self,
        state: RegistrationState,
        request_id: str,
        *,
        correlation_id: str | None = None,
    ) -> None:
        if state.auto_recovery_available is False:
            raise RegistrationError(
                "Automatic credential recovery is unavailable; manual recovery required",
                code=state.auto_recovery_reason or "credentials_recovery_required",
                status_code=409,
                correlation_id=correlation_id,
            )
        if self._logic.contract_version == "1.0":
            self._logic.store.update(
                self._logic.record_auto_recovery_updater(
                    state.app_id,
                    available=False,
                    reason="registration_recovery_1_1_unsupported",
                    recovery_status="credentials_recovery_required",
                    error_code="exchange_token_consumed",
                )
            )
            raise RegistrationError(
                "Credentials were already issued; provide a recovery challenge to re-exchange",
                code="credentials_recovery_required",
                status_code=409,
                correlation_id=correlation_id,
            )
        url = (
            f"{self._logic.config.issuer}/api/v1/applications/register-requests"
            "/intents/recovery/credentials"
        )
        body = self._logic.build_recovery_body(state)
        try:
            resp = self._transport.request(
                "POST",
                url,
                context="Registration credentials recovery",
                json=body,
                idempotent=False,
            )
            data = _parse_json(resp, context="Registration credentials recovery")
        except RegistrationError as exc:
            if exc.status_code == 404 and exc.code != "registration_operation_not_found":
                self._logic.store.update(
                    self._logic.record_auto_recovery_updater(
                        state.app_id,
                        available=False,
                        reason="registration_recovery_1_1_unsupported",
                        recovery_status="credentials_recovery_required",
                        error_code=exc.code,
                    )
                )
                raise RegistrationError(
                    "Credentials were already issued; provide a recovery challenge to re-exchange",
                    code="credentials_recovery_required",
                    status_code=409,
                    correlation_id=exc.correlation_id,
                ) from None
            rec_status = (
                "access_revoked"
                if exc.code in {"access_revoked", "application_inactive"}
                else "manual_recovery_required"
            )
            self._logic.store.update(
                self._logic.record_auto_recovery_updater(
                    state.app_id,
                    available=False,
                    reason=exc.code,
                    recovery_status=rec_status,
                    error_code=exc.code,
                )
            )
            raise
        except AuthError as exc:
            if exc.code == "recovery_limit_exceeded":
                self._logic.store.update(
                    self._logic.record_auto_recovery_updater(
                        state.app_id,
                        available=False,
                        reason=exc.code,
                        recovery_status="manual_recovery_required",
                        error_code=exc.code,
                    )
                )
            else:
                self._logic.store.update(
                    self._logic.record_error_updater(
                        state.app_id, exc.code, recovery_status="recovery_failed"
                    )
                )
            raise
        exchanged = _extract_exchanged(data)
        self._credentials._logic.commit_exchanged(request_id, exchanged)

    def _complete_exchange(
        self,
        request_id: str,
        *,
        oauth_client_id: str | None,
        challenge_id: str | None,
        recovery_challenge_id: str | None,
        app_id: str,
    ) -> None:
        try:
            self._credentials.exchange_credentials(
                request_id,
                oauth_client_id=oauth_client_id,
                challenge_id=challenge_id,
            )
        except CredentialsError as exc:
            if exc.code == "exchange_token_consumed":
                if recovery_challenge_id:
                    self._credentials.recover_credentials(request_id, recovery_challenge_id)
                    return
                state = cast(RegistrationState | None, self._logic.store.load())
                if state is not None and state.operation_id:
                    self._auto_recover_credentials(
                        state, request_id, correlation_id=exc.correlation_id
                    )
                    return
                self._logic.store.update(
                    self._logic.record_error_updater(
                        app_id,
                        "exchange_token_consumed",
                        recovery_status="credentials_recovery_required",
                    )
                )
                raise RegistrationError(
                    "Credentials were already issued; provide a recovery challenge to re-exchange",
                    code="credentials_recovery_required",
                    status_code=409,
                    correlation_id=exc.correlation_id,
                ) from None
            raise

    def resume_registration(
        self,
        *,
        auto_exchange: bool = True,
        recovery_challenge_id: str | None = None,
    ) -> RegistrationStatus:
        state = cast(RegistrationState | None, self._logic.store.load())
        if self._logic.is_registered(state):
            return self._logic.status_from_state(state)
        if state is None or not state.operation_id:
            if state is not None and state.request_id:
                req = self.poll_status(state.request_id)
                if req.status in {"approved", "partially_approved"} and auto_exchange:
                    self._complete_exchange(
                        req.request_id,
                        oauth_client_id=req.oauth_client_id,
                        challenge_id=state.challenge_id,
                        recovery_challenge_id=recovery_challenge_id,
                        app_id=state.app_id,
                    )
                updated = cast(RegistrationState | None, self._logic.store.load())
                return self._logic.status_from_state(updated, fallback_app_id=state.app_id)
            return RegistrationStatus(
                app_id=(state.app_id if state else self._logic.config.application_slug or ""),
                status="unregistered",
            )
        if self._logic.contract_supported is False:
            self._logic.store.update(
                self._logic.record_error_updater(
                    state.app_id,
                    "registration_recovery_unsupported",
                    recovery_status="unsupported",
                )
            )
            raise RegistrationError(
                "Registration recovery is not supported by server",
                code="registration_recovery_unsupported",
            )
        url = f"{self._logic.config.issuer}/api/v1/applications/register-requests/intents/recovery"
        body = self._logic.build_recovery_body(state)
        try:
            resp = self._transport.request(
                "POST", url, context="Registration recovery", json=body, idempotent=True
            )
            data = _parse_json(resp, context="Registration recovery")
        except RegistrationError as exc:
            if exc.status_code == 404 and exc.code == "registration_operation_not_found":
                self._logic.store.update(
                    self._logic.record_error_updater(
                        state.app_id, exc.code, recovery_status="not_found"
                    )
                )
                return RegistrationStatus(
                    app_id=state.app_id,
                    status="unregistered",
                    operation_id=state.operation_id,
                )
            if exc.status_code == 404:
                self._logic.store.update(
                    self._logic.record_error_updater(
                        state.app_id,
                        "registration_recovery_unsupported",
                        recovery_status="unsupported",
                    )
                )
                raise RegistrationError(
                    "Registration recovery is not supported by server",
                    code="registration_recovery_unsupported",
                    status_code=404,
                    correlation_id=exc.correlation_id,
                ) from None
            self._logic.store.update(
                self._logic.record_error_updater(
                    state.app_id, exc.code, recovery_status="recovery_failed"
                )
            )
            raise
        except AuthError as exc:
            self._logic.store.update(
                self._logic.record_error_updater(
                    state.app_id, exc.code, recovery_status="recovery_failed"
                )
            )
            raise

        updated = cast(
            RegistrationState,
            self._logic.store.update(self._logic.apply_recovery_updater(state.app_id, data)),
        )
        status_name = str(data.get("status") or updated.status or "awaiting_confirmation")
        req_id = updated.request_id
        if status_name in {"approved", "partially_approved"} and auto_exchange and req_id:
            req = self.poll_status(req_id)
            self._complete_exchange(
                req.request_id,
                oauth_client_id=req.oauth_client_id,
                challenge_id=updated.challenge_id,
                recovery_challenge_id=recovery_challenge_id,
                app_id=updated.app_id,
            )
            reloaded_state: RegistrationState | None = self._logic.store.load()
            if reloaded_state is not None:
                updated = reloaded_state
        elif status_name == "credentials_issued" and auto_exchange and req_id:
            self.poll_status(req_id)
            if recovery_challenge_id:
                self._credentials.recover_credentials(req_id, recovery_challenge_id)
            else:
                self._auto_recover_credentials(updated, req_id)
            reloaded_after: RegistrationState | None = self._logic.store.load()
            if reloaded_after is not None:
                updated = reloaded_after
        return self._logic.status_from_state(updated)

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
        request_id: str | None = None,
        *,
        timeout: float = 60.0,
        poll_interval: float = 2.0,
        auto_exchange: bool = True,
        recovery_challenge_id: str | None = None,
    ) -> ConnectionRequest:
        deadline = time.monotonic() + timeout
        effective_req_id = request_id
        while True:
            if effective_req_id is None:
                resumed = self.resume_registration(
                    auto_exchange=auto_exchange,
                    recovery_challenge_id=recovery_challenge_id,
                )
                if resumed.is_registered:
                    state = cast(RegistrationState, self._logic.store.load())
                    return self._logic.connection_request_from_state(state)
                if resumed.status in {"rejected", "cancelled", "expired"}:
                    raise RegistrationError(
                        f"Registration request {resumed.status}",
                        code=f"registration_{resumed.status}",
                    )
                if resumed.request_id:
                    effective_req_id = resumed.request_id
                    if resumed.status in {"approved", "partially_approved"}:
                        return self.poll_status(effective_req_id)
            else:
                req = self.poll_status(effective_req_id)
                if req.status in {"approved", "partially_approved"}:
                    if auto_exchange:
                        cur_state = cast(RegistrationState | None, self._logic.store.load())
                        if not self._logic.is_registered(cur_state):
                            self._complete_exchange(
                                effective_req_id,
                                oauth_client_id=req.oauth_client_id,
                                challenge_id=cur_state.challenge_id if cur_state else None,
                                recovery_challenge_id=recovery_challenge_id,
                                app_id=req.app_id,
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
        recovery_challenge_id: str | None = None,
    ) -> ConnectionRequest:
        """Check local credentials or complete/resume pending registration.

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
                return self._logic.connection_request_from_state(state, status="approved")
            if state is not None and state.operation_id:
                resumed = self.resume_registration(
                    auto_exchange=auto_exchange,
                    recovery_challenge_id=recovery_challenge_id,
                )
                updated = cast(RegistrationState | None, self._logic.store.load())
                if resumed.is_registered and updated is not None:
                    return self._logic.connection_request_from_state(updated)
                if resumed.status in {"approved", "partially_approved"} and updated is not None:
                    return self._logic.connection_request_from_state(
                        updated, status=resumed.status
                    )
                if resumed.status in {"rejected", "cancelled", "expired"}:
                    raise RegistrationError(
                        f"Registration request {resumed.status}",
                        code=f"registration_{resumed.status}",
                    )
                if resumed.status == "awaiting_confirmation":
                    raise RegistrationPendingError(
                        "Registration intent is awaiting owner confirmation",
                        code="registration_awaiting_confirmation",
                    )
                if resumed.status == "pending":
                    raise RegistrationPendingError(
                        "Registration request is pending owner approval",
                        code="registration_pending",
                    )
            if state is not None and state.request_id:
                req = self.poll_status(state.request_id)
                if req.status in {"approved", "partially_approved"}:
                    if auto_exchange:
                        self._complete_exchange(
                            req.request_id,
                            oauth_client_id=req.oauth_client_id,
                            challenge_id=state.challenge_id,
                            recovery_challenge_id=recovery_challenge_id,
                            app_id=state.app_id,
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

    def set_contract_support(
        self, supported: bool | None, version: str | None = None
    ) -> None:
        self._logic.set_contract_support(supported, version)

    def get_diagnostic_snapshot(self) -> dict[str, Any] | None:
        res = self._logic.store.load()
        if inspect.isawaitable(res):
            if hasattr(res, "close"):
                res.close()
            return None
        return self._logic.diagnostic_snapshot(cast(RegistrationState | None, res))

    async def aget_diagnostic_snapshot(self) -> dict[str, Any]:
        state = cast(RegistrationState | None, await _maybe_await(self._logic.store.load()))
        return self._logic.diagnostic_snapshot(state)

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
        force_new: bool = False,
    ) -> PreparedConnectionIntent:
        mf = manifest or build_manifest_from_config(self._logic.config)
        effective_return_to = return_to or mf.redirect_uris[0]
        existing = cast(RegistrationState | None, await _maybe_await(self._logic.store.load()))
        effective_challenge = challenge_id or (existing.challenge_id if existing else None)
        reg_state = cast(
            RegistrationState,
            await _maybe_await(
                self._logic.store.update(
                    self._logic.prepare_operation_updater(
                        mf,
                        verification_method,
                        effective_challenge,
                        effective_return_to,
                        state,
                        force_new=force_new,
                    )
                )
            ),
        )
        body = self._logic.build_intent_body(
            reg_state, mf, verification_method, effective_challenge, effective_return_to, state
        )
        url = f"{self._logic.config.issuer}/api/v1/applications/register-requests/intents"
        try:
            resp = await self._transport.request(
                "POST", url, context="Connect intent", json=body, idempotent=True
            )
            data = _parse_json(resp, context="Connect intent")
        except AuthError as exc:
            await _maybe_await(
                self._logic.store.update(self._logic.record_error_updater(mf.app_id, exc.code))
            )
            raise
        intent_id = data.get("intent_id")
        authorize_url = data.get("authorize_url")
        if not isinstance(intent_id, str) or not isinstance(authorize_url, str):
            raise ResponseValidationError(
                "Connect intent response missing intent_id or authorize_url"
            )
        expires_at = parse_datetime(data.get("expires_at"))
        await _maybe_await(
            self._logic.store.update(
                self._logic.record_intent_updater(mf.app_id, intent_id, authorize_url, expires_at)
            )
        )
        return PreparedConnectionIntent(
            intent_id=intent_id,
            authorize_url=authorize_url,
            expires_at=expires_at,
            operation_id=reg_state.operation_id,
        )

    async def get_registration_status(self, *, refresh: bool = False) -> RegistrationStatus:
        state = cast(RegistrationState | None, await _maybe_await(self._logic.store.load()))
        if not refresh:
            return self._logic.status_from_state(
                state, fallback_app_id=self._logic.config.application_slug or ""
            )
        return await self.resume_registration(auto_exchange=False)

    async def _auto_recover_credentials(
        self,
        state: RegistrationState,
        request_id: str,
        *,
        correlation_id: str | None = None,
    ) -> None:
        if state.auto_recovery_available is False:
            raise RegistrationError(
                "Automatic credential recovery is unavailable; manual recovery required",
                code=state.auto_recovery_reason or "credentials_recovery_required",
                status_code=409,
                correlation_id=correlation_id,
            )
        if self._logic.contract_version == "1.0":
            await _maybe_await(
                self._logic.store.update(
                    self._logic.record_auto_recovery_updater(
                        state.app_id,
                        available=False,
                        reason="registration_recovery_1_1_unsupported",
                        recovery_status="credentials_recovery_required",
                        error_code="exchange_token_consumed",
                    )
                )
            )
            raise RegistrationError(
                "Credentials were already issued; provide a recovery challenge to re-exchange",
                code="credentials_recovery_required",
                status_code=409,
                correlation_id=correlation_id,
            )
        url = (
            f"{self._logic.config.issuer}/api/v1/applications/register-requests"
            "/intents/recovery/credentials"
        )
        body = self._logic.build_recovery_body(state)
        try:
            resp = await self._transport.request(
                "POST",
                url,
                context="Registration credentials recovery",
                json=body,
                idempotent=False,
            )
            data = _parse_json(resp, context="Registration credentials recovery")
        except RegistrationError as exc:
            if exc.status_code == 404 and exc.code != "registration_operation_not_found":
                await _maybe_await(
                    self._logic.store.update(
                        self._logic.record_auto_recovery_updater(
                            state.app_id,
                            available=False,
                            reason="registration_recovery_1_1_unsupported",
                            recovery_status="credentials_recovery_required",
                            error_code=exc.code,
                        )
                    )
                )
                raise RegistrationError(
                    "Credentials were already issued; provide a recovery challenge to re-exchange",
                    code="credentials_recovery_required",
                    status_code=409,
                    correlation_id=exc.correlation_id,
                ) from None
            rec_status = (
                "access_revoked"
                if exc.code in {"access_revoked", "application_inactive"}
                else "manual_recovery_required"
            )
            await _maybe_await(
                self._logic.store.update(
                    self._logic.record_auto_recovery_updater(
                        state.app_id,
                        available=False,
                        reason=exc.code,
                        recovery_status=rec_status,
                        error_code=exc.code,
                    )
                )
            )
            raise
        except AuthError as exc:
            if exc.code == "recovery_limit_exceeded":
                await _maybe_await(
                    self._logic.store.update(
                        self._logic.record_auto_recovery_updater(
                            state.app_id,
                            available=False,
                            reason=exc.code,
                            recovery_status="manual_recovery_required",
                            error_code=exc.code,
                        )
                    )
                )
            else:
                await _maybe_await(
                    self._logic.store.update(
                        self._logic.record_error_updater(
                            state.app_id, exc.code, recovery_status="recovery_failed"
                        )
                    )
                )
            raise
        exchanged = _extract_exchanged(data)
        await self._credentials._logic.acommit_exchanged(request_id, exchanged)

    async def _complete_exchange(
        self,
        request_id: str,
        *,
        oauth_client_id: str | None,
        challenge_id: str | None,
        recovery_challenge_id: str | None,
        app_id: str,
    ) -> None:
        try:
            await self._credentials.exchange_credentials(
                request_id,
                oauth_client_id=oauth_client_id,
                challenge_id=challenge_id,
            )
        except CredentialsError as exc:
            if exc.code == "exchange_token_consumed":
                if recovery_challenge_id:
                    await self._credentials.recover_credentials(request_id, recovery_challenge_id)
                    return
                state = cast(
                    RegistrationState | None, await _maybe_await(self._logic.store.load())
                )
                if state is not None and state.operation_id:
                    await self._auto_recover_credentials(
                        state, request_id, correlation_id=exc.correlation_id
                    )
                    return
                await _maybe_await(
                    self._logic.store.update(
                        self._logic.record_error_updater(
                            app_id,
                            "exchange_token_consumed",
                            recovery_status="credentials_recovery_required",
                        )
                    )
                )
                raise RegistrationError(
                    "Credentials were already issued; provide a recovery challenge to re-exchange",
                    code="credentials_recovery_required",
                    status_code=409,
                    correlation_id=exc.correlation_id,
                ) from None
            raise

    async def resume_registration(
        self,
        *,
        auto_exchange: bool = True,
        recovery_challenge_id: str | None = None,
    ) -> RegistrationStatus:
        state = cast(RegistrationState | None, await _maybe_await(self._logic.store.load()))
        if self._logic.is_registered(state):
            return self._logic.status_from_state(state)
        if state is None or not state.operation_id:
            if state is not None and state.request_id:
                req = await self.poll_status(state.request_id)
                if req.status in {"approved", "partially_approved"} and auto_exchange:
                    await self._complete_exchange(
                        req.request_id,
                        oauth_client_id=req.oauth_client_id,
                        challenge_id=state.challenge_id,
                        recovery_challenge_id=recovery_challenge_id,
                        app_id=state.app_id,
                    )
                updated = cast(
                    RegistrationState | None, await _maybe_await(self._logic.store.load())
                )
                return self._logic.status_from_state(updated, fallback_app_id=state.app_id)
            return RegistrationStatus(
                app_id=(state.app_id if state else self._logic.config.application_slug or ""),
                status="unregistered",
            )
        if self._logic.contract_supported is False:
            await _maybe_await(
                self._logic.store.update(
                    self._logic.record_error_updater(
                        state.app_id,
                        "registration_recovery_unsupported",
                        recovery_status="unsupported",
                    )
                )
            )
            raise RegistrationError(
                "Registration recovery is not supported by server",
                code="registration_recovery_unsupported",
            )
        url = f"{self._logic.config.issuer}/api/v1/applications/register-requests/intents/recovery"
        body = self._logic.build_recovery_body(state)
        try:
            resp = await self._transport.request(
                "POST", url, context="Registration recovery", json=body, idempotent=True
            )
            data = _parse_json(resp, context="Registration recovery")
        except RegistrationError as exc:
            if exc.status_code == 404 and exc.code == "registration_operation_not_found":
                await _maybe_await(
                    self._logic.store.update(
                        self._logic.record_error_updater(
                            state.app_id, exc.code, recovery_status="not_found"
                        )
                    )
                )
                return RegistrationStatus(
                    app_id=state.app_id,
                    status="unregistered",
                    operation_id=state.operation_id,
                )
            if exc.status_code == 404:
                await _maybe_await(
                    self._logic.store.update(
                        self._logic.record_error_updater(
                            state.app_id,
                            "registration_recovery_unsupported",
                            recovery_status="unsupported",
                        )
                    )
                )
                raise RegistrationError(
                    "Registration recovery is not supported by server",
                    code="registration_recovery_unsupported",
                    status_code=404,
                    correlation_id=exc.correlation_id,
                ) from None
            await _maybe_await(
                self._logic.store.update(
                    self._logic.record_error_updater(
                        state.app_id, exc.code, recovery_status="recovery_failed"
                    )
                )
            )
            raise
        except AuthError as exc:
            await _maybe_await(
                self._logic.store.update(
                    self._logic.record_error_updater(
                        state.app_id, exc.code, recovery_status="recovery_failed"
                    )
                )
            )
            raise

        updated = cast(
            RegistrationState,
            await _maybe_await(
                self._logic.store.update(self._logic.apply_recovery_updater(state.app_id, data))
            ),
        )
        status_name = str(data.get("status") or updated.status or "awaiting_confirmation")
        req_id = updated.request_id
        if status_name in {"approved", "partially_approved"} and auto_exchange and req_id:
            req = await self.poll_status(req_id)
            await self._complete_exchange(
                req.request_id,
                oauth_client_id=req.oauth_client_id,
                challenge_id=updated.challenge_id,
                recovery_challenge_id=recovery_challenge_id,
                app_id=updated.app_id,
            )
            reloaded_state: RegistrationState | None = await _maybe_await(
                self._logic.store.load()
            )
            if reloaded_state is not None:
                updated = reloaded_state
        elif status_name == "credentials_issued" and auto_exchange and req_id:
            await self.poll_status(req_id)
            if recovery_challenge_id:
                await self._credentials.recover_credentials(req_id, recovery_challenge_id)
            else:
                await self._auto_recover_credentials(updated, req_id)
            reloaded_after: RegistrationState | None = await _maybe_await(
                self._logic.store.load()
            )
            if reloaded_after is not None:
                updated = reloaded_after
        return self._logic.status_from_state(updated)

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
        request_id: str | None = None,
        *,
        timeout: float = 60.0,
        poll_interval: float = 2.0,
        auto_exchange: bool = True,
        recovery_challenge_id: str | None = None,
    ) -> ConnectionRequest:
        deadline = time.monotonic() + timeout
        effective_req_id = request_id
        while True:
            if effective_req_id is None:
                resumed = await self.resume_registration(
                    auto_exchange=auto_exchange,
                    recovery_challenge_id=recovery_challenge_id,
                )
                if resumed.is_registered:
                    state = cast(
                        RegistrationState, await _maybe_await(self._logic.store.load())
                    )
                    return self._logic.connection_request_from_state(state)
                if resumed.status in {"rejected", "cancelled", "expired"}:
                    raise RegistrationError(
                        f"Registration request {resumed.status}",
                        code=f"registration_{resumed.status}",
                    )
                if resumed.request_id:
                    effective_req_id = resumed.request_id
                    if resumed.status in {"approved", "partially_approved"}:
                        return await self.poll_status(effective_req_id)
            else:
                req = await self.poll_status(effective_req_id)
                if req.status in {"approved", "partially_approved"}:
                    if auto_exchange:
                        cur_state = cast(
                            RegistrationState | None, await _maybe_await(self._logic.store.load())
                        )
                        if not self._logic.is_registered(cur_state):
                            await self._complete_exchange(
                                effective_req_id,
                                oauth_client_id=req.oauth_client_id,
                                challenge_id=cur_state.challenge_id if cur_state else None,
                                recovery_challenge_id=recovery_challenge_id,
                                app_id=req.app_id,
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
        recovery_challenge_id: str | None = None,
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
                return self._logic.connection_request_from_state(state, status="approved")
            if state is not None and state.operation_id:
                resumed = await self.resume_registration(
                    auto_exchange=auto_exchange,
                    recovery_challenge_id=recovery_challenge_id,
                )
                updated = cast(
                    RegistrationState | None, await _maybe_await(self._logic.store.load())
                )
                if resumed.is_registered and updated is not None:
                    return self._logic.connection_request_from_state(updated)
                if resumed.status in {"approved", "partially_approved"} and updated is not None:
                    return self._logic.connection_request_from_state(
                        updated, status=resumed.status
                    )
                if resumed.status in {"rejected", "cancelled", "expired"}:
                    raise RegistrationError(
                        f"Registration request {resumed.status}",
                        code=f"registration_{resumed.status}",
                    )
                if resumed.status == "awaiting_confirmation":
                    raise RegistrationPendingError(
                        "Registration intent is awaiting owner confirmation",
                        code="registration_awaiting_confirmation",
                    )
                if resumed.status == "pending":
                    raise RegistrationPendingError(
                        "Registration request is pending owner approval",
                        code="registration_pending",
                    )
            if state is not None and state.request_id:
                req = await self.poll_status(state.request_id)
                if req.status in {"approved", "partially_approved"}:
                    if auto_exchange:
                        await self._complete_exchange(
                            req.request_id,
                            oauth_client_id=req.oauth_client_id,
                            challenge_id=state.challenge_id,
                            recovery_challenge_id=recovery_challenge_id,
                            app_id=state.app_id,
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
