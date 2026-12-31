"""Asynchronous high-level AsyncAuthClient facade."""

from __future__ import annotations

import asyncio
import inspect
import threading
from pathlib import Path
from typing import Any

import httpx

from .config import AuthConfig
from .credentials.manager import AsyncCredentialsManager, apply_state_to_config
from .data_deletion.service import AsyncDataDeletionService
from .diagnostics.service import AsyncDiagnosticsService
from .discovery import AsyncDiscoveryService
from .models.registration import CompatibilityReport, RegistrationState
from .oauth.backchannel import AsyncBackChannelLogoutService
from .oauth.client import AsyncOAuthClient
from .permissions.access import AsyncAccessValidator
from .permissions.guard import AsyncWebSocketSSEGuard
from .profile.client import AsyncProfileService
from .registration.manager import AsyncRegistrationManager
from .sessions.manager import AsyncSessionManager
from .storage.file import FileCredentialsStore
from .storage.interfaces import (
    AsyncBackChannelOperationStore,
    AsyncCredentialsStore,
    AsyncDataDeletionStore,
    AsyncDistributedLock,
    AsyncPendingAuthorizationStore,
    AsyncSessionStore,
    CredentialsStore,
)
from .storage.memory import (
    AsyncInMemoryBackChannelStore,
    AsyncInMemoryDataDeletionStore,
    AsyncInMemoryPendingAuthorizationStore,
    AsyncInMemorySessionStore,
    InMemoryCredentialsStore,
)
from .storage.redis import AsyncRedisSessionStore
from .transport import AsyncTransport


def _resolve_credentials_store(
    config: AuthConfig, credentials_store: CredentialsStore | AsyncCredentialsStore | None
) -> CredentialsStore | AsyncCredentialsStore:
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
    config: AuthConfig, session_store: AsyncSessionStore | None
) -> tuple[AsyncSessionStore, bool]:
    if session_store is not None:
        return session_store, False
    if config.session_store and config.session_store.startswith(("redis://", "rediss://")):
        return AsyncRedisSessionStore(config.session_store, config=config), True
    return AsyncInMemorySessionStore(), False


class AsyncAuthClient:
    """Asynchronous universal client for Auth M4.1 (API v1, Integration Contract 1.4)."""

    def __init__(
        self,
        config: AuthConfig,
        *,
        credentials_store: CredentialsStore | AsyncCredentialsStore | None = None,
        session_store: AsyncSessionStore | None = None,
        pending_store: AsyncPendingAuthorizationStore | None = None,
        backchannel_store: AsyncBackChannelOperationStore | None = None,
        data_deletion_store: AsyncDataDeletionStore | None = None,
        lock: AsyncDistributedLock | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._credentials_store = _resolve_credentials_store(config, credentials_store)
        initial_state: RegistrationState | None = None
        if not inspect.iscoroutinefunction(self._credentials_store.load):
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                loaded = self._credentials_store.load()
                if isinstance(loaded, RegistrationState):
                    initial_state = loaded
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
        self._pending_store = pending_store or AsyncInMemoryPendingAuthorizationStore()
        self._backchannel_store = backchannel_store or AsyncInMemoryBackChannelStore()
        self._data_deletion_store = data_deletion_store or AsyncInMemoryDataDeletionStore()

        self._transport = AsyncTransport(effective, transport=transport)
        self.discovery = AsyncDiscoveryService(effective, self._transport)
        self.credentials = AsyncCredentialsManager(
            effective,
            self._credentials_store,
            self._transport,
            on_state_updated=self._apply_state,
        )
        self.registration = AsyncRegistrationManager(
            effective,
            self._credentials_store,
            self._transport,
            self.credentials,
            lock=lock,
        )
        self.oauth = AsyncOAuthClient(
            effective, self._transport, self.discovery, self._pending_store
        )
        self.backchannel = AsyncBackChannelLogoutService(
            effective, self.discovery, self._backchannel_store
        )
        self.access = AsyncAccessValidator(effective, self._transport)
        self.ws_guard = AsyncWebSocketSSEGuard(self.access)
        self.profile = AsyncProfileService(effective, self._transport, self.discovery)
        self.sessions = AsyncSessionManager(
            effective, self._session_store, self.access, self.oauth, profile=self.profile
        )
        self.data_deletion = AsyncDataDeletionService(
            effective, self._transport, self.discovery, self._data_deletion_store
        )
        self.diagnostics = AsyncDiagnosticsService(
            effective,
            self._transport,
            data_deletion_enabled_fn=lambda: self.data_deletion.has_handler,
            registration_status_fn=self.registration.get_diagnostic_snapshot,
        )

    @property
    def config(self) -> AuthConfig:
        return self._config

    def sync_state(self) -> None:
        state = self.credentials.load()
        if state is not None and state.client_id and state.version != self._applied_version:
            self._apply_state(state)

    async def async_sync_state(self) -> None:
        state = await self.credentials.aload()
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

    async def initialize(
        self,
        *,
        check_compatibility: bool = True,
        raise_on_incompatible: bool = True,
        send_diagnostics: bool = False,
        start_periodic_diagnostics: bool = False,
    ) -> CompatibilityReport:
        """Load persisted credentials, fetch OIDC Discovery, and verify compatibility."""
        await self.async_sync_state()
        report = await self.discovery.check_compatibility(
            raise_on_incompatible=raise_on_incompatible if check_compatibility else False
        )
        self.registration.set_contract_support(
            report.registration_recovery_supported,
            report.registration_recovery_version,
        )
        if send_diagnostics and self._config.diagnostics_enabled and self._config.client_secret:
            await self.diagnostics.send_report(fail_silently=True)
        if start_periodic_diagnostics and self._config.diagnostics_enabled:
            self.diagnostics.start_periodic()
        return report

    async def aclose(self) -> None:
        await self.diagnostics.aclose()
        await self._transport.aclose()
        if self._owns_session_store and hasattr(self._session_store, "aclose"):
            aclose_fn: Any = self._session_store.aclose
            await aclose_fn()

    async def __aenter__(self) -> AsyncAuthClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()
