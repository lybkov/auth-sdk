"""OAuth 2.0 / OIDC Authorization Code + PKCE S256, token validation, refresh, revoke."""

from __future__ import annotations

import base64
import hashlib
import secrets
from collections.abc import Mapping
from contextlib import suppress
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from ..config import AuthConfig
from ..discovery import AsyncDiscoveryService, DiscoveryService
from ..exceptions import (
    AuthUnavailableError,
    ClientConfigurationError,
    ConfigurationError,
    OAuthFlowError,
    PermissionDeniedError,
    RateLimitError,
    ResponseValidationError,
    StateError,
    TokenValidationError,
    error_from_status,
    extract_error_code,
)
from ..models.common import parse_timestamp, utcnow
from ..models.session import AuthorizationRequest, AuthorizationResult
from ..models.tokens import IdTokenClaims, IntrospectionResult, OAuthTokens
from ..models.user import UserContext
from ..storage.interfaces import AsyncPendingAuthorizationStore, PendingAuthorizationStore
from ..transport import AsyncTransport, SyncTransport, extract_correlation_id

_TOKEN_ERRORS = frozenset(
    {
        "invalid_request",
        "invalid_client",
        "invalid_grant",
        "unauthorized_client",
        "unsupported_grant_type",
        "invalid_scope",
        "access_denied",
        "temporarily_unavailable",
    }
)


def pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _audiences(value: Any) -> tuple[str, ...]:
    if isinstance(value, str) and value:
        return (value,)
    if isinstance(value, list) and value and all(isinstance(item, str) for item in value):
        return tuple(value)
    raise TokenValidationError("Invalid audience")


def _integer(value: Any, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TokenValidationError(f"Invalid {name}")
    return value


def validate_id_token_claims(
    claims: Mapping[str, Any],
    config: AuthConfig,
    *,
    expected_nonce: str | None = None,
    now: datetime | None = None,
) -> IdTokenClaims:
    moment = now or utcnow()
    timestamp = int(moment.timestamp())
    issuer = claims.get("iss")
    if not isinstance(issuer, str) or issuer != config.issuer:
        raise TokenValidationError("ID token issuer mismatch")
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        raise TokenValidationError("ID token subject is missing")
    audiences = _audiences(claims.get("aud"))
    client_id = config.require_client_id()
    if client_id not in audiences:
        raise TokenValidationError("ID token audience mismatch")
    azp = claims.get("azp")
    if azp is not None and azp != client_id:
        raise TokenValidationError("ID token authorized party mismatch")
    if len(audiences) > 1 and azp is None:
        raise TokenValidationError("ID token azp is required for multiple audiences")
    expires = _integer(claims.get("exp"), "exp")
    issued = _integer(claims.get("iat"), "iat")
    if expires <= timestamp - config.clock_skew_seconds:
        raise TokenValidationError("ID token expired")
    if issued > timestamp + config.clock_skew_seconds:
        raise TokenValidationError("ID token issued in the future")
    if expires - issued > 86400:
        raise TokenValidationError("ID token lifetime is too long")
    nonce = claims.get("nonce")
    if expected_nonce is not None:
        if not isinstance(nonce, str) or not secrets.compare_digest(nonce, expected_nonce):
            raise TokenValidationError("ID token nonce mismatch")
    elif nonce is not None and not isinstance(nonce, str):
        raise TokenValidationError("Invalid ID token nonce")
    if "events" in claims:
        raise TokenValidationError("Logout token cannot be used as an ID token")
    amr = claims.get("amr")
    return IdTokenClaims(
        issuer=issuer,
        subject=subject,
        audiences=audiences,
        expires_at=parse_timestamp(expires) or moment,
        issued_at=parse_timestamp(issued) or moment,
        nonce=nonce if isinstance(nonce, str) else None,
        authorized_party=azp if isinstance(azp, str) else None,
        session_id=claims.get("sid") if isinstance(claims.get("sid"), str) else None,
        auth_time=parse_timestamp(claims.get("auth_time")),
        amr=tuple(amr) if isinstance(amr, list) and all(isinstance(x, str) for x in amr) else (),
        acr=claims.get("acr") if isinstance(claims.get("acr"), str) else None,
        name=claims.get("name") if isinstance(claims.get("name"), str) else None,
        preferred_username=(
            claims.get("preferred_username")
            if isinstance(claims.get("preferred_username"), str)
            else None
        ),
        email=claims.get("email") if isinstance(claims.get("email"), str) else None,
        email_verified=(
            claims.get("email_verified") if isinstance(claims.get("email_verified"), bool) else None
        ),
        raw=dict(claims),
    )


def _append_query(endpoint: str, params: Mapping[str, str]) -> str:
    parsed = urlsplit(endpoint)
    query = parse_qsl(parsed.query, keep_blank_values=True) + list(params.items())
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(query), ""))


def _client_auth_args(
    config: AuthConfig, form: dict[str, str]
) -> tuple[dict[str, str], httpx.BasicAuth | None]:
    client_id = config.require_client_id()
    if config.token_endpoint_auth_method == "none":
        form["client_id"] = client_id
        return form, None
    if config.client_secret is None:
        raise ConfigurationError("client_secret is required for confidential OAuth client")
    secret = config.client_secret.get_secret_value()
    if config.token_endpoint_auth_method == "client_secret_basic":
        return form, httpx.BasicAuth(client_id, secret)
    form["client_id"] = client_id
    form["client_secret"] = secret
    return form, None


def _oauth_error(response: httpx.Response) -> OAuthFlowError:
    corr_id = extract_correlation_id(response)
    payload: Any = None
    with suppress(ValueError):
        payload = response.json()
    code = extract_error_code(payload)
    if code and code not in _TOKEN_ERRORS and response.status_code >= 500:
        code = None
    if response.status_code == 429:
        retry_after: float | None = None
        raw_ra = response.headers.get("retry-after")
        if raw_ra:
            with suppress(ValueError):
                retry_after = float(raw_ra)
        raise RateLimitError(
            "Token endpoint rate limited",
            code=code or "rate_limited",
            retry_after=retry_after,
            correlation_id=corr_id,
        )
    if response.status_code >= 500:
        raise AuthUnavailableError(
            "Token endpoint unavailable",
            code=code or "unavailable",
            correlation_id=corr_id,
        )
    if code in {"invalid_client", "unauthorized_client"}:
        raise ClientConfigurationError(
            "OAuth client configuration rejected",
            code=code,
            status_code=503,
            correlation_id=corr_id,
        )
    return OAuthFlowError(
        "OAuth request failed",
        code=code or "oauth_error",
        status_code=response.status_code,
        correlation_id=corr_id,
    )


def _parse_token_response(response: httpx.Response) -> OAuthTokens:
    if response.status_code != 200:
        raise _oauth_error(response)
    try:
        payload = response.json()
    except ValueError:
        raise ResponseValidationError("Token endpoint returned non-JSON") from None
    if not isinstance(payload, dict):
        raise ResponseValidationError("Token endpoint returned invalid JSON")
    try:
        return OAuthTokens.from_response(payload)
    except ValueError:
        raise ResponseValidationError("Token response failed validation") from None


def _begin_authorization(
    config: AuthConfig,
    discovery: Mapping[str, Any],
    *,
    redirect_uri: str | None,
    scopes: tuple[str, ...] | None,
    state: str | None,
    nonce: str | None,
    code_verifier: str | None,
    prompt: str | None,
    max_age: int | None,
    acr_values: str | None,
    return_to: str | None = None,
) -> tuple[str, AuthorizationRequest]:
    moment = utcnow()
    client_id = config.require_client_id()
    if config.token_endpoint_auth_method != "none" and config.client_secret is None:
        raise ClientConfigurationError(
            "client_secret is required for confidential OAuth authorization",
            code="invalid_client",
            status_code=503,
        )
    target_redirect = redirect_uri or config.redirect_uri
    if target_redirect is None:
        raise StateError("redirect_uri is required")
    selected_scopes = tuple(scopes) if scopes is not None else config.scopes
    if "openid" not in selected_scopes:
        raise StateError("openid scope is required for OIDC login")
    final_state = state or secrets.token_urlsafe(32)
    final_nonce = nonce or secrets.token_urlsafe(32)
    verifier = code_verifier or secrets.token_urlsafe(48)
    if not 43 <= len(verifier) <= 128:
        raise StateError("PKCE verifier must contain 43-128 characters")
    challenge = pkce_challenge(verifier)
    req = AuthorizationRequest(
        state=final_state,
        nonce=final_nonce,
        code_verifier=verifier,
        code_challenge=challenge,
        redirect_uri=target_redirect,
        scopes=selected_scopes,
        created_at=moment,
        expires_at=moment + timedelta(seconds=config.state_ttl_seconds),
        return_to=return_to,
    )
    params: dict[str, str] = {
        "client_id": client_id,
        "redirect_uri": target_redirect,
        "response_type": "code",
        "scope": " ".join(selected_scopes),
        "state": final_state,
        "nonce": final_nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if prompt is not None:
        params["prompt"] = prompt
    if max_age is not None:
        params["max_age"] = str(max_age)
    if acr_values is not None:
        params["acr_values"] = acr_values
    url = _append_query(str(discovery["authorization_endpoint"]), params)
    return url, req


def _user_from_id_claims(claims: IdTokenClaims, config: AuthConfig) -> UserContext:
    return UserContext(
        subject=claims.subject,
        issuer=claims.issuer,
        client_id=config.require_client_id(),
        session_id=claims.session_id,
        auth_time=claims.auth_time,
        amr=claims.amr,
        acr=claims.acr,
        name=claims.name,
        preferred_username=claims.preferred_username,
        email=claims.email,
        email_verified=claims.email_verified,
        expires_at=claims.expires_at,
        claims=claims.raw,
    )


class OAuthClient:
    """Synchronous OAuth 2.0 / OIDC client."""

    def __init__(
        self,
        config: AuthConfig,
        transport: SyncTransport,
        discovery: DiscoveryService,
        pending_store: PendingAuthorizationStore,
    ) -> None:
        self.config = config
        self._transport = transport
        self._discovery = discovery
        self._pending = pending_store

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    def create_authorization_url(
        self,
        *,
        redirect_uri: str | None = None,
        scopes: tuple[str, ...] | None = None,
        state: str | None = None,
        nonce: str | None = None,
        code_verifier: str | None = None,
        prompt: str | None = None,
        max_age: int | None = None,
        acr_values: str | None = None,
        return_to: str | None = None,
    ) -> tuple[str, AuthorizationRequest]:
        discovery = self._discovery.get_discovery()
        url, req = _begin_authorization(
            self.config,
            discovery,
            redirect_uri=redirect_uri,
            scopes=scopes,
            state=state,
            nonce=nonce,
            code_verifier=code_verifier,
            prompt=prompt,
            max_age=max_age,
            acr_values=acr_values,
            return_to=return_to,
        )
        self._pending.put(req)
        return url, req

    def exchange_code(
        self,
        code: str,
        *,
        state: str,
        iss: str | None = None,
        redirect_uri: str | None = None,
    ) -> AuthorizationResult:
        if iss is not None and iss != self.config.issuer:
            raise OAuthFlowError("OAuth Mix-Up detected: issuer mismatch", code="issuer_mismatch")
        pending = self._pending.consume(state)
        if pending is None or pending.is_expired():
            raise StateError("Authorization state is missing, expired, or already used")
        if redirect_uri is not None and redirect_uri != pending.redirect_uri:
            raise StateError("Callback redirect_uri mismatch")
        discovery = self._discovery.get_discovery()
        form, auth = _client_auth_args(
            self.config,
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": pending.redirect_uri,
                "code_verifier": pending.code_verifier,
            },
        )
        response = self._transport.request(
            "POST",
            str(discovery["token_endpoint"]),
            context="Token exchange",
            data=form,
            auth=auth,
            idempotent=False,
        )
        tokens = _parse_token_response(response)
        if not tokens.id_token:
            raise TokenValidationError("OIDC token response missing id_token")
        _, raw_claims = self._discovery.verify_jwt(tokens.id_token)
        id_claims = validate_id_token_claims(raw_claims, self.config, expected_nonce=pending.nonce)
        return AuthorizationResult(
            tokens=tokens,
            id_token=id_claims,
            user=_user_from_id_claims(id_claims, self.config),
            return_to=pending.return_to,
        )

    def supports_refresh_recovery(self) -> bool:
        if (
            not self.config.refresh_recovery_enabled
            or self.config.client_type != "confidential"
            or self.config.token_endpoint_auth_method == "none"
            or self.config.client_secret is None
            or not self.config.instance_private_jwk
        ):
            return False
        discovery = self._discovery.get_discovery()
        return (
            discovery.get("refresh_recovery_supported") is True
            and str(discovery.get("refresh_recovery_version") or "") == "1.0"
        )

    def refresh_tokens(
        self,
        refresh_token: str,
        *,
        scopes: tuple[str, ...] | None = None,
        idempotency_key: str | None = None,
        recovery_proof: str | None = None,
    ) -> OAuthTokens:
        """Exchange a refresh token, optionally with Refresh Recovery idempotency."""
        discovery = self._discovery.get_discovery()
        raw_form: dict[str, str] = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
        }
        if scopes:
            raw_form["scope"] = " ".join(scopes)
        form, auth = _client_auth_args(self.config, raw_form)
        headers: dict[str, str] = {}
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        if recovery_proof is not None:
            headers["X-Refresh-Recovery-Proof"] = recovery_proof
        response = self._transport.request(
            "POST",
            str(discovery["token_endpoint"]),
            context="Token refresh",
            data=form,
            auth=auth,
            headers=headers or None,
            idempotent=False,
        )
        return _parse_token_response(response)

    def revoke_token(self, token: str, *, token_type_hint: str | None = None) -> None:
        discovery = self._discovery.get_discovery()
        endpoint = discovery.get("revocation_endpoint")
        if not isinstance(endpoint, str):
            raise ConfigurationError("Issuer does not advertise revocation_endpoint")
        raw_form: dict[str, str] = {"token": token}
        if token_type_hint is not None:
            raw_form["token_type_hint"] = token_type_hint
        form, auth = _client_auth_args(self.config, raw_form)
        response = self._transport.request(
            "POST",
            endpoint,
            context="Token revocation",
            data=form,
            auth=auth,
            idempotent=True,
        )
        if response.status_code not in (200, 204):
            raise error_from_status(
                response.status_code, correlation_id=extract_correlation_id(response)
            )

    def introspect_token(
        self, token: str, *, token_type_hint: str | None = None
    ) -> IntrospectionResult:
        if self.config.token_endpoint_auth_method == "none":
            raise PermissionDeniedError(
                "Public clients cannot call token introspection",
                code="public_client_forbidden",
            )
        discovery = self._discovery.get_discovery()
        endpoint = discovery.get("introspection_endpoint")
        if not isinstance(endpoint, str):
            raise ConfigurationError("Issuer does not advertise introspection_endpoint")
        raw_form: dict[str, str] = {"token": token}
        if token_type_hint is not None:
            raw_form["token_type_hint"] = token_type_hint
        form, auth = _client_auth_args(self.config, raw_form)
        response = self._transport.request(
            "POST",
            endpoint,
            context="Token introspection",
            data=form,
            auth=auth,
            idempotent=True,
        )
        if response.status_code != 200:
            raise error_from_status(
                response.status_code, correlation_id=extract_correlation_id(response)
            )
        data = response.json()
        if not isinstance(data, dict) or not isinstance(data.get("active"), bool):
            raise ResponseValidationError("Invalid introspection response")
        scope_str = data.get("scope")
        return IntrospectionResult(
            active=data["active"],
            subject=data.get("sub") if isinstance(data.get("sub"), str) else None,
            client_id=data.get("client_id") if isinstance(data.get("client_id"), str) else None,
            issuer=data.get("iss") if isinstance(data.get("iss"), str) else None,
            scopes=tuple(scope_str.split()) if isinstance(scope_str, str) else (),
            session_id=data.get("sid") if isinstance(data.get("sid"), str) else None,
            expires_at=parse_timestamp(data.get("exp")),
            token_type=data.get("token_type") if isinstance(data.get("token_type"), str) else None,
            raw=data,
        )

    def build_logout_url(
        self,
        *,
        id_token_hint: str | None = None,
        post_logout_redirect_uri: str | None = None,
        state: str | None = None,
    ) -> str:
        discovery = self._discovery.get_discovery()
        endpoint = discovery.get("end_session_endpoint")
        if not isinstance(endpoint, str):
            raise ConfigurationError("Issuer does not advertise end_session_endpoint")
        params: dict[str, str] = {"client_id": self.config.require_client_id()}
        if id_token_hint is not None:
            params["id_token_hint"] = id_token_hint
        redirect = post_logout_redirect_uri or self.config.post_logout_redirect_uri
        if redirect is not None:
            params["post_logout_redirect_uri"] = redirect
        if state is not None:
            params["state"] = state
        return _append_query(endpoint, params)


class AsyncOAuthClient:
    """Asynchronous OAuth 2.0 / OIDC client."""

    def __init__(
        self,
        config: AuthConfig,
        transport: AsyncTransport,
        discovery: AsyncDiscoveryService,
        pending_store: AsyncPendingAuthorizationStore,
    ) -> None:
        self.config = config
        self._transport = transport
        self._discovery = discovery
        self._pending = pending_store

    def update_config(self, config: AuthConfig) -> None:
        self.config = config

    async def create_authorization_url(
        self,
        *,
        redirect_uri: str | None = None,
        scopes: tuple[str, ...] | None = None,
        state: str | None = None,
        nonce: str | None = None,
        code_verifier: str | None = None,
        prompt: str | None = None,
        max_age: int | None = None,
        acr_values: str | None = None,
        return_to: str | None = None,
    ) -> tuple[str, AuthorizationRequest]:
        discovery = await self._discovery.get_discovery()
        url, req = _begin_authorization(
            self.config,
            discovery,
            redirect_uri=redirect_uri,
            scopes=scopes,
            state=state,
            nonce=nonce,
            code_verifier=code_verifier,
            prompt=prompt,
            max_age=max_age,
            acr_values=acr_values,
            return_to=return_to,
        )
        await self._pending.put(req)
        return url, req

    async def exchange_code(
        self,
        code: str,
        *,
        state: str,
        iss: str | None = None,
        redirect_uri: str | None = None,
    ) -> AuthorizationResult:
        if iss is not None and iss != self.config.issuer:
            raise OAuthFlowError("OAuth Mix-Up detected: issuer mismatch", code="issuer_mismatch")
        pending = await self._pending.consume(state)
        if pending is None or pending.is_expired():
            raise StateError("Authorization state is missing, expired, or already used")
        if redirect_uri is not None and redirect_uri != pending.redirect_uri:
            raise StateError("Callback redirect_uri mismatch")
        discovery = await self._discovery.get_discovery()
        form, auth = _client_auth_args(
            self.config,
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": pending.redirect_uri,
                "code_verifier": pending.code_verifier,
            },
        )
        response = await self._transport.request(
            "POST",
            str(discovery["token_endpoint"]),
            context="Token exchange",
            data=form,
            auth=auth,
            idempotent=False,
        )
        tokens = _parse_token_response(response)
        if not tokens.id_token:
            raise TokenValidationError("OIDC token response missing id_token")
        _, raw_claims = await self._discovery.verify_jwt(tokens.id_token)
        id_claims = validate_id_token_claims(raw_claims, self.config, expected_nonce=pending.nonce)
        return AuthorizationResult(
            tokens=tokens,
            id_token=id_claims,
            user=_user_from_id_claims(id_claims, self.config),
            return_to=pending.return_to,
        )

    async def supports_refresh_recovery(self) -> bool:
        if (
            not self.config.refresh_recovery_enabled
            or self.config.client_type != "confidential"
            or self.config.token_endpoint_auth_method == "none"
            or self.config.client_secret is None
            or not self.config.instance_private_jwk
        ):
            return False
        discovery = await self._discovery.get_discovery()
        return (
            discovery.get("refresh_recovery_supported") is True
            and str(discovery.get("refresh_recovery_version") or "") == "1.0"
        )

    async def refresh_tokens(
        self,
        refresh_token: str,
        *,
        scopes: tuple[str, ...] | None = None,
        idempotency_key: str | None = None,
        recovery_proof: str | None = None,
    ) -> OAuthTokens:
        discovery = await self._discovery.get_discovery()
        raw_form: dict[str, str] = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
        }
        if scopes:
            raw_form["scope"] = " ".join(scopes)
        form, auth = _client_auth_args(self.config, raw_form)
        headers: dict[str, str] = {}
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        if recovery_proof is not None:
            headers["X-Refresh-Recovery-Proof"] = recovery_proof
        response = await self._transport.request(
            "POST",
            str(discovery["token_endpoint"]),
            context="Token refresh",
            data=form,
            auth=auth,
            headers=headers or None,
            idempotent=False,
        )
        return _parse_token_response(response)

    async def revoke_token(self, token: str, *, token_type_hint: str | None = None) -> None:
        discovery = await self._discovery.get_discovery()
        endpoint = discovery.get("revocation_endpoint")
        if not isinstance(endpoint, str):
            raise ConfigurationError("Issuer does not advertise revocation_endpoint")
        raw_form: dict[str, str] = {"token": token}
        if token_type_hint is not None:
            raw_form["token_type_hint"] = token_type_hint
        form, auth = _client_auth_args(self.config, raw_form)
        response = await self._transport.request(
            "POST",
            endpoint,
            context="Token revocation",
            data=form,
            auth=auth,
            idempotent=True,
        )
        if response.status_code not in (200, 204):
            raise error_from_status(
                response.status_code, correlation_id=extract_correlation_id(response)
            )

    async def introspect_token(
        self, token: str, *, token_type_hint: str | None = None
    ) -> IntrospectionResult:
        if self.config.token_endpoint_auth_method == "none":
            raise PermissionDeniedError(
                "Public clients cannot call token introspection",
                code="public_client_forbidden",
            )
        discovery = await self._discovery.get_discovery()
        endpoint = discovery.get("introspection_endpoint")
        if not isinstance(endpoint, str):
            raise ConfigurationError("Issuer does not advertise introspection_endpoint")
        raw_form: dict[str, str] = {"token": token}
        if token_type_hint is not None:
            raw_form["token_type_hint"] = token_type_hint
        form, auth = _client_auth_args(self.config, raw_form)
        response = await self._transport.request(
            "POST",
            endpoint,
            context="Token introspection",
            data=form,
            auth=auth,
            idempotent=True,
        )
        if response.status_code != 200:
            raise error_from_status(
                response.status_code, correlation_id=extract_correlation_id(response)
            )
        data = response.json()
        if not isinstance(data, dict) or not isinstance(data.get("active"), bool):
            raise ResponseValidationError("Invalid introspection response")
        scope_str = data.get("scope")
        return IntrospectionResult(
            active=data["active"],
            subject=data.get("sub") if isinstance(data.get("sub"), str) else None,
            client_id=data.get("client_id") if isinstance(data.get("client_id"), str) else None,
            issuer=data.get("iss") if isinstance(data.get("iss"), str) else None,
            scopes=tuple(scope_str.split()) if isinstance(scope_str, str) else (),
            session_id=data.get("sid") if isinstance(data.get("sid"), str) else None,
            expires_at=parse_timestamp(data.get("exp")),
            token_type=data.get("token_type") if isinstance(data.get("token_type"), str) else None,
            raw=data,
        )

    async def build_logout_url(
        self,
        *,
        id_token_hint: str | None = None,
        post_logout_redirect_uri: str | None = None,
        state: str | None = None,
    ) -> str:
        discovery = await self._discovery.get_discovery()
        endpoint = discovery.get("end_session_endpoint")
        if not isinstance(endpoint, str):
            raise ConfigurationError("Issuer does not advertise end_session_endpoint")
        params: dict[str, str] = {"client_id": self.config.require_client_id()}
        if id_token_hint is not None:
            params["id_token_hint"] = id_token_hint
        redirect = post_logout_redirect_uri or self.config.post_logout_redirect_uri
        if redirect is not None:
            params["post_logout_redirect_uri"] = redirect
        if state is not None:
            params["state"] = state
        return _append_query(endpoint, params)
