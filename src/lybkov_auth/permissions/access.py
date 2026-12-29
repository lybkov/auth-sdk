"""Fail-closed online access validation against POST /api/v1/access/validate."""

from __future__ import annotations

import asyncio
import hashlib
import threading
import time
from collections import OrderedDict
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

import httpx

from ..config import AuthConfig, SecretValue
from ..exceptions import (
    AuthenticationError,
    ConfigurationError,
    PermissionDeniedError,
    ResponseValidationError,
    error_from_status,
)
from ..models.common import utcnow
from ..models.user import AccessDecision
from ..transport import AsyncTransport, SyncTransport, extract_correlation_id


def _basic_auth(config: AuthConfig) -> httpx.BasicAuth:
    if config.token_endpoint_auth_method == "none" or config.client_type == "public":
        raise PermissionDeniedError(
            "Public clients cannot call online access validation",
            code="public_client_forbidden",
        )
    secret = config.client_secret
    if not isinstance(secret, SecretValue) or not config.client_id:
        raise ConfigurationError(
            "Online access validation requires confidential client credentials"
        )
    return httpx.BasicAuth(config.client_id, secret.get_secret_value())


def _build_payload(
    token: str,
    token_type_hint: str | None,
    required_scopes: tuple[str, ...],
    required_permissions: tuple[str, ...],
) -> dict[str, Any]:
    if not token or len(token) > 8192:
        raise AuthenticationError("Invalid access token")
    payload: dict[str, Any] = {
        "token": token,
        "required_scopes": list(required_scopes),
        "required_permissions": list(required_permissions),
    }
    if token_type_hint is not None:
        payload["token_type_hint"] = token_type_hint
    return payload


def _single_flight_key(
    config: AuthConfig,
    token: str,
    token_type_hint: str | None,
    required_scopes: tuple[str, ...],
    required_permissions: tuple[str, ...],
    session_id: str | None = None,
) -> tuple[str, str, str, str | None, tuple[str, ...], tuple[str, ...], str | None]:
    token_digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return (
        config.issuer,
        config.effective_client_id,
        token_digest,
        token_type_hint,
        tuple(required_scopes),
        tuple(required_permissions),
        session_id,
    )


@dataclass(slots=True)
class _CacheEntry:
    decision: AccessDecision
    cache_expires_at: float
    token_digest: str
    issuer: str
    subject: str | None
    session_id: str | None
    local_session_id: str | None


class _AccessDecisionCache:
    """Bounded TTL+LRU cache for successful access validation decisions."""

    def __init__(self) -> None:
        self._entries: OrderedDict[tuple[Any, ...], _CacheEntry] = OrderedDict()
        self.hits = 0
        self.misses = 0
        self.coalesced = 0
        self.invalidations = 0
        self.evictions = 0

    def _purge_expired(self, now_mono: float) -> None:
        expired = [k for k, v in self._entries.items() if now_mono >= v.cache_expires_at]
        for k in expired:
            self._entries.pop(k, None)

    def get(self, key: tuple[Any, ...], config: AuthConfig) -> AccessDecision | None:
        if not config.access_cache_enabled or config.access_cache_ttl_seconds <= 0:
            self.misses += 1
            return None
        now_mono = time.monotonic()
        entry = self._entries.get(key)
        if entry is None:
            self.misses += 1
            return None
        if now_mono >= entry.cache_expires_at:
            self._entries.pop(key, None)
            self.misses += 1
            return None
        user = entry.decision.user
        if (
            not entry.decision.active
            or not entry.decision.allowed
            or user is None
            or user.issuer != config.issuer
        ):
            self._entries.pop(key, None)
            self.misses += 1
            return None
        now_utc = utcnow()
        if user.expires_at is not None and now_utc >= user.expires_at:
            self._entries.pop(key, None)
            self.misses += 1
            return None
        if user.session_expires_at is not None and now_utc >= user.session_expires_at:
            self._entries.pop(key, None)
            self.misses += 1
            return None
        self._entries.move_to_end(key)
        self.hits += 1
        return entry.decision

    def put(
        self,
        key: tuple[Any, ...],
        decision: AccessDecision,
        config: AuthConfig,
        *,
        token_digest: str,
        local_session_id: str | None = None,
    ) -> None:
        if not config.access_cache_enabled or config.access_cache_ttl_seconds <= 0:
            return
        user = decision.user
        if not decision.active or not decision.allowed or user is None:
            return
        ttl = float(config.access_cache_ttl_seconds)
        now_utc = utcnow()
        if user.expires_at is not None:
            ttl = min(ttl, (user.expires_at - now_utc).total_seconds())
        if user.session_expires_at is not None:
            ttl = min(ttl, (user.session_expires_at - now_utc).total_seconds())
        if ttl <= 0:
            return
        now_mono = time.monotonic()
        self._purge_expired(now_mono)
        while len(self._entries) >= config.access_cache_max_entries and key not in self._entries:
            self._entries.popitem(last=False)
            self.evictions += 1
        self._entries[key] = _CacheEntry(
            decision=decision,
            cache_expires_at=now_mono + ttl,
            token_digest=token_digest,
            issuer=config.issuer,
            subject=user.subject,
            session_id=user.session_id,
            local_session_id=local_session_id,
        )
        self._entries.move_to_end(key)

    def invalidate(
        self,
        token: str | None = None,
        *,
        subject: str | None = None,
        session_id: str | None = None,
        issuer: str | None = None,
    ) -> int:
        if token is None and subject is None and session_id is None:
            return self.clear()
        target_digest = (
            hashlib.sha256(token.encode("utf-8")).hexdigest() if token is not None else None
        )
        to_remove: list[tuple[Any, ...]] = []
        for k, entry in self._entries.items():
            if target_digest is not None and entry.token_digest == target_digest:
                to_remove.append(k)
                continue
            if issuer is not None and entry.issuer != issuer:
                continue
            if subject is not None and entry.subject == subject:
                if (
                    session_id is None
                    or entry.session_id == session_id
                    or entry.local_session_id == session_id
                ):
                    to_remove.append(k)
                    continue
            elif session_id is not None and (
                entry.session_id == session_id or entry.local_session_id == session_id
            ):
                to_remove.append(k)
        for k in to_remove:
            self._entries.pop(k, None)
        self.invalidations += len(to_remove)
        return len(to_remove)

    def clear(self) -> int:
        count = len(self._entries)
        self._entries.clear()
        self.invalidations += count
        return count

    def metrics(self, config: AuthConfig) -> dict[str, Any]:
        self._purge_expired(time.monotonic())
        return {
            "enabled": config.access_cache_enabled,
            "ttl_seconds": config.access_cache_ttl_seconds,
            "max_entries": config.access_cache_max_entries,
            "size": len(self._entries),
            "hits": self.hits,
            "misses": self.misses,
            "coalesced": self.coalesced,
            "invalidations": self.invalidations,
            "evictions": self.evictions,
        }


def _parse_decision(response: httpx.Response, *, issuer: str) -> AccessDecision:
    corr_id = extract_correlation_id(response)
    if response.status_code != 200:
        payload: Any = None
        with suppress(ValueError):
            payload = response.json()
        if (
            response.status_code == 429
            and isinstance(payload, dict)
            and "retry_after" not in payload
        ):
            raw_ra = response.headers.get("Retry-After")
            if raw_ra:
                with suppress(ValueError):
                    payload["retry_after"] = float(raw_ra.strip())
        elif response.status_code == 429 and payload is None:
            raw_ra = response.headers.get("Retry-After")
            if raw_ra:
                with suppress(ValueError):
                    payload = {"retry_after": float(raw_ra.strip())}
        # 429 and 5xx must fail closed with 503/429
        raise error_from_status(response.status_code, payload, correlation_id=corr_id)
    try:
        data = response.json()
    except ValueError:
        raise ResponseValidationError(
            "Access validation returned non-JSON", correlation_id=corr_id
        ) from None
    if not isinstance(data, dict):
        raise ResponseValidationError(
            "Access validation returned invalid JSON", correlation_id=corr_id
        )
    try:
        return AccessDecision.from_response(data, issuer=issuer)
    except (ValueError, KeyError, TypeError):
        raise ResponseValidationError(
            "Access validation response failed validation", correlation_id=corr_id
        ) from None


def _enforce_decision(
    decision: AccessDecision,
    config: AuthConfig,
    *,
    required_scopes: tuple[str, ...],
    required_permissions: tuple[str, ...],
    required_roles: tuple[str, ...],
) -> AccessDecision:
    if not decision.active or decision.user is None:
        raise AuthenticationError("Access token is not active")
    user = decision.user
    missing_scopes = tuple(s for s in required_scopes if s not in user.scopes)
    missing_permissions = tuple(p for p in required_permissions if p not in user.permissions)
    if not decision.allowed or missing_scopes or missing_permissions:
        raise PermissionDeniedError(
            "Insufficient scopes or permissions",
            missing_scopes=missing_scopes,
            missing_permissions=missing_permissions,
        )
    if config.access_mode == "owner_only" and not user.has_role("owner"):
        raise PermissionDeniedError(
            "Application is in owner_only mode",
            code="owner_only_denied",
        )
    if required_roles and not any(user.has_role(r) for r in required_roles):
        raise PermissionDeniedError(
            "Required role missing",
            code="role_denied",
        )
    return decision


class _SyncFlight:
    def __init__(self) -> None:
        self.event = threading.Event()
        self.decision: AccessDecision | None = None
        self.error: BaseException | None = None


class AccessValidator:
    """Synchronous fail-closed online access validator."""

    def __init__(self, config: AuthConfig, transport: SyncTransport) -> None:
        self.config = config
        self._transport = transport
        self._lock = threading.Lock()
        self._inflight: dict[tuple[Any, ...], _SyncFlight] = {}
        self._cache = _AccessDecisionCache()

    def update_config(self, config: AuthConfig) -> None:
        with self._lock:
            self.config = config
            self._cache.clear()

    def invalidate(
        self,
        token: str | None = None,
        *,
        subject: str | None = None,
        session_id: str | None = None,
        issuer: str | None = None,
    ) -> int:
        with self._lock:
            return self._cache.invalidate(
                token, subject=subject, session_id=session_id, issuer=issuer
            )

    def invalidate_all(self) -> int:
        with self._lock:
            return self._cache.clear()

    def cache_metrics(self) -> dict[str, Any]:
        with self._lock:
            return self._cache.metrics(self.config)

    def validate(
        self,
        token: str,
        *,
        token_type_hint: str | None = None,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
        session_id: str | None = None,
        use_cache: bool = True,
    ) -> AccessDecision:
        auth = _basic_auth(self.config)
        payload = _build_payload(token, token_type_hint, required_scopes, required_permissions)
        key = _single_flight_key(
            self.config,
            token,
            token_type_hint,
            required_scopes,
            required_permissions,
            session_id=session_id,
        )
        token_digest = key[2]
        with self._lock:
            if use_cache:
                cached = self._cache.get(key, self.config)
                if cached is not None:
                    return cached
            existing = self._inflight.get(key)
            if existing is None:
                flight = _SyncFlight()
                self._inflight[key] = flight
                is_leader = True
            else:
                flight = existing
                self._cache.coalesced += 1
                is_leader = False

        if not is_leader:
            flight.event.wait()
            if flight.error is not None:
                raise flight.error
            assert flight.decision is not None
            return flight.decision

        try:
            response = self._transport.request(
                "POST",
                self.config.access_url,
                context="Access validation",
                json=payload,
                auth=auth,
                timeout=self.config.access_operation_timeout,
                attempt_timeout=self.config.access_timeout,
                idempotent=True,
                retries=self.config.access_retries,
                retry_delay=self.config.access_retry_delay_seconds,
                respect_retry_after=True,
            )
            decision = _parse_decision(response, issuer=self.config.issuer)
            with self._lock:
                self._cache.put(
                    key,
                    decision,
                    self.config,
                    token_digest=token_digest,
                    local_session_id=session_id,
                )
            flight.decision = decision
            return decision
        except BaseException as exc:
            flight.error = exc
            raise
        finally:
            with self._lock:
                self._inflight.pop(key, None)
            flight.event.set()

    def require(
        self,
        token: str,
        *,
        token_type_hint: str | None = None,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
        required_roles: tuple[str, ...] = (),
        session_id: str | None = None,
        use_cache: bool = True,
    ) -> AccessDecision:
        decision = self.validate(
            token,
            token_type_hint=token_type_hint,
            required_scopes=required_scopes,
            required_permissions=required_permissions,
            session_id=session_id,
            use_cache=use_cache,
        )
        return _enforce_decision(
            decision,
            self.config,
            required_scopes=required_scopes,
            required_permissions=required_permissions,
            required_roles=required_roles,
        )


class AsyncAccessValidator:
    """Asynchronous fail-closed online access validator."""

    def __init__(self, config: AuthConfig, transport: AsyncTransport) -> None:
        self.config = config
        self._transport = transport
        self._inflight: dict[tuple[Any, ...], asyncio.Future[AccessDecision]] = {}
        self._cache = _AccessDecisionCache()

    def update_config(self, config: AuthConfig) -> None:
        self.config = config
        self._cache.clear()

    def invalidate(
        self,
        token: str | None = None,
        *,
        subject: str | None = None,
        session_id: str | None = None,
        issuer: str | None = None,
    ) -> int:
        return self._cache.invalidate(
            token, subject=subject, session_id=session_id, issuer=issuer
        )

    def invalidate_all(self) -> int:
        return self._cache.clear()

    def cache_metrics(self) -> dict[str, Any]:
        return self._cache.metrics(self.config)

    async def validate(
        self,
        token: str,
        *,
        token_type_hint: str | None = None,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
        session_id: str | None = None,
        use_cache: bool = True,
    ) -> AccessDecision:
        auth = _basic_auth(self.config)
        payload = _build_payload(token, token_type_hint, required_scopes, required_permissions)
        key = _single_flight_key(
            self.config,
            token,
            token_type_hint,
            required_scopes,
            required_permissions,
            session_id=session_id,
        )
        token_digest = key[2]
        if use_cache:
            cached = self._cache.get(key, self.config)
            if cached is not None:
                return cached
        existing = self._inflight.get(key)
        if existing is not None:
            self._cache.coalesced += 1
            return await asyncio.shield(existing)

        loop = asyncio.get_running_loop()
        future: asyncio.Future[AccessDecision] = loop.create_future()
        self._inflight[key] = future
        try:
            response = await self._transport.request(
                "POST",
                self.config.access_url,
                context="Access validation",
                json=payload,
                auth=auth,
                timeout=self.config.access_operation_timeout,
                attempt_timeout=self.config.access_timeout,
                idempotent=True,
                retries=self.config.access_retries,
                retry_delay=self.config.access_retry_delay_seconds,
                respect_retry_after=True,
            )
            decision = _parse_decision(response, issuer=self.config.issuer)
            self._cache.put(
                key,
                decision,
                self.config,
                token_digest=token_digest,
                local_session_id=session_id,
            )
            if not future.done():
                future.set_result(decision)
            return decision
        except BaseException as exc:
            if not future.done():
                future.set_exception(exc)
            raise
        finally:
            self._inflight.pop(key, None)

    async def require(
        self,
        token: str,
        *,
        token_type_hint: str | None = None,
        required_scopes: tuple[str, ...] = (),
        required_permissions: tuple[str, ...] = (),
        required_roles: tuple[str, ...] = (),
        session_id: str | None = None,
        use_cache: bool = True,
    ) -> AccessDecision:
        decision = await self.validate(
            token,
            token_type_hint=token_type_hint,
            required_scopes=required_scopes,
            required_permissions=required_permissions,
            session_id=session_id,
            use_cache=use_cache,
        )
        return _enforce_decision(
            decision,
            self.config,
            required_scopes=required_scopes,
            required_permissions=required_permissions,
            required_roles=required_roles,
        )
