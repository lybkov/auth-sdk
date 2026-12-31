"""Synchronous high-level AuthClient facade."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import httpx

from .config import AuthConfig
from .credentials.manager import CredentialsManager, apply_state_to_config
from .data_deletion.service import DataDeletionService
from .diagnostics.service import DiagnosticsService
from .discovery import DiscoveryService
from .models.registration import CompatibilityReport, RegistrationState
from .oauth.backchannel import BackChannelLogoutService
from .oauth.client import OAuthClient
from .permissions.access import AccessValidator
from .permissions.guard import WebSocketSSEGuard
from .profile.client import ProfileService
from .registration.manager import RegistrationManager
from .sessions.manager import SessionManager
from .storage.file import FileCredentialsStore
from .storage.interfaces import (
    BackChannelOperationStore,
    CredentialsStore,
    DataDeletionStore,
    DistributedLock,
    PendingAuthorizationStore,
    SessionStore,
)
from .storage.memory import (
    InMemoryBackChannelStore,
    InMemoryCredentialsStore,
    InMemoryDataDeletionStore,
    InMemoryPendingAuthorizationStore,
    InMemorySessionStore,
)
from .storage.redis import RedisSessionStore
from .transport import SyncTransport


def _resolve_credentials_store(
    config: AuthConfig, credentials_store: CredentialsStore | None
) -> CredentialsStore:
    if credentials_store is not None:
        return credentials_store
    if config.credentials_store is not None:
        return FileCredentialsStore(
            Path(config.credentials_store),
            encryption_key=config.storage_encryption_key,
            namespace=f"{config.issuer}|{config.application_slug or config.client_id or ''}",
        )
    return InMemoryCredentialsStore()


def _resolve_session_store(
    config: AuthConfig, session_store: SessionStore | None
) -> tuple[SessionStore, bool]:
    if session_store is not None:
        return session_store, False
    if config.session_store and config.session_store.startswith(("redis://", "rediss://")):
        return RedisSessionStore(config.session_store, config=config), True
    return InMemorySessionStore(), False


class AuthClient:
    """Synchronous universal client for Auth M4.1 (API v1, Integration Contract 1.3)."""

    def __init__(
        self,
        config: AuthConfig,
        *,
        credentials_store: CredentialsStore | None = None,
        session_store: SessionStore | None = None,
        pending_store: PendingAuthorizationStore | None = None,
        backchannel_store: BackChannelOperationStore | None = None,
        data_deletion_store: DataDeletionStore | None = None,
        lock: DistributedLock | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._credentials_store = _resolve_credentials_store(config, credentials_store)
        initial_state = self._credentials_store.load()
        effective = (
            apply_state_to_config(config, initial_state) if initial_state is not None else config
        )
        self._config = effective
        self._applied_version: int | None = (
            initial_state.version if initial_state is not None and initial_state.client_id else None
        )

        self._session_store, self._owns_session_store = _resolve_session_store(
            effective, session_store
        )
        self._pending_store = pending_store or InMemoryPendingAuthorizationStore()
        self._backchannel_store = backchannel_store or InMemoryBackChannelStore()
        self._data_deletion_store = data_deletion_store or InMemoryDataDeletionStore()

        self._transport = SyncTransport(effective, transport=transport)
        self.discovery = DiscoveryService(effective, self._transport)
        self.credentials = CredentialsManager(
            effective,
            self._credentials_store,
            self._transport,
            on_state_updated=self._apply_state,
        )
        self.registration = RegistrationManager(
            effective,
            self._credentials_store,
            self._transport,
            self.credentials,
            lock=lock,
        )
        self.oauth = OAuthClient(effective, self._transport, self.discovery, self._pending_store)
        self.backchannel = BackChannelLogoutService(
            effective, self.discovery, self._backchannel_store
        )
        self.access = AccessValidator(effective, self._transport)
        self.ws_guard = WebSocketSSEGuard(self.access)
        self.profile = ProfileService(effective, self._transport, self.discovery)
        self.sessions = SessionManager(
            effective, self._session_store, self.access, self.oauth, profile=self.profile
        )
        self.data_deletion = DataDeletionService(
            effective, self._transport, self.discovery, self._data_deletion_store
        )
        self.diagnostics = DiagnosticsService(
            effective,
            self._transport,
            data_deletion_enabled_fn=lambda: self.data_deletion.has_handler,
            registration_status_fn=self.registration.get_diagnostic_snapshot,
        )

    @property
    def config(self) -> AuthConfig:
        return self._config

    def sync_state(self) -> None:
        state = self._credentials_store.load()
        if state is not None and state.client_id and state.version != self._applied_version:
            self._apply_state(state)

    def _apply_state(self, state: RegistrationState) -> None:
        with self._lock:
            if self._applied_version is not None and state.version <= self._applied_version:
                return
            updated = apply_state_to_config(self._config, state)
            self._config = updated
            self._applied_version = state.version
            for comp in (
                self._transport,
                self.discovery,
                self.credentials,
                self.registration,
                self.oauth,
                self.backchannel,
                self.access,
                self.sessions,
                self.profile,
                self.data_deletion,
                self.diagnostics,
            ):
                comp.update_config(updated)

    def initialize(
        self,
        *,
        check_compatibility: bool = True,
        raise_on_incompatible: bool = True,
        send_diagnostics: bool = False,
        start_periodic_diagnostics: bool = False,
    ) -> CompatibilityReport:
        """Load persisted credentials, fetch OIDC Discovery, and verify compatibility."""
        self.sync_state()
        report = self.discovery.check_compatibility(
            raise_on_incompatible=raise_on_incompatible if check_compatibility else False
        )
        self.registration.set_contract_support(
            report.registration_recovery_supported,
            report.registration_recovery_version,
        )
        if send_diagnostics and self._config.diagnostics_enabled and self._config.client_secret:
            self.diagnostics.send_report(fail_silently=True)
        if start_periodic_diagnostics and self._config.diagnostics_enabled:
            self.diagnostics.start_periodic()
        return report

    def close(self) -> None:
        self.diagnostics.close()
        self._transport.close()
        if self._owns_session_store and hasattr(self._session_store, "close"):
            close_fn: Any = self._session_store.close
            close_fn()

    def __enter__(self) -> AuthClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()
