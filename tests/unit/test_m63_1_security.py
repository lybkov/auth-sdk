"""M6.3.1 Security tests SEC-01..SEC-12 for SDK Refresh Recovery (Ed25519-only)."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from joserfc import jwk, jwt

from lybkov_auth import AuthConfig, SecretValue
from lybkov_auth.credentials.pop import sign_refresh_recovery_proof
from lybkov_auth.exceptions import CredentialsError
from lybkov_auth.models.common import utcnow
from lybkov_auth.models.session import LocalSession
from lybkov_auth.models.tokens import OAuthTokens
from lybkov_auth.models.user import AccessDecision, UserContext
from lybkov_auth.oauth.client import OAuthClient
from lybkov_auth.sessions.manager import SessionManager, refresh_token_digest
from lybkov_auth.sessions.recovery import can_sign_recovery_proof
from lybkov_auth.storage import FileSessionStore, InMemoryPendingAuthorizationStore


def _gen_ed25519_jwk() -> dict[str, Any]:
    key = jwk.OKPKey.generate_key("Ed25519")
    return dict(key.as_dict(private=True))


class _StubValidator:
    def require(self, access_token: str, **_kwargs: Any) -> AccessDecision:
        return AccessDecision(
            active=True,
            allowed=True,
            user=UserContext(
                subject="user-1",
                issuer="https://auth.example.test",
                client_id="client-1",
                session_id="sid-1",
                session_expires_at=utcnow() + timedelta(hours=1),
            ),
        )


class _DummyDiscovery:
    def __init__(self, *, supported: bool = True) -> None:
        self.supported = supported

    def get_discovery(self) -> dict[str, Any]:
        return {
            "issuer": "https://auth.example.test",
            "token_endpoint": "https://auth.example.test/oauth/token",
            "refresh_recovery_supported": self.supported,
            "refresh_recovery_version": "1.0",
        }


class _TrackingOAuth:
    def __init__(self, *, supported: bool = True) -> None:
        self.supported = supported
        self.calls: list[dict[str, Any]] = []

    def supports_refresh_recovery(self) -> bool:
        return self.supported

    def refresh_tokens(
        self,
        refresh_token: str,
        *,
        scopes: tuple[str, ...] | None = None,
        idempotency_key: str | None = None,
        recovery_proof: str | None = None,
    ) -> OAuthTokens:
        self.calls.append(
            {
                "refresh_token": refresh_token,
                "idempotency_key": idempotency_key,
                "recovery_proof": recovery_proof,
            }
        )
        return OAuthTokens(
            access_token="at-2",
            token_type="Bearer",
            refresh_token="rt-2",
            expires_in=300,
            obtained_at=utcnow(),
        )


def _expired_session(session_id: str = "sess-sec-1") -> LocalSession:
    now = utcnow()
    return LocalSession(
        id=session_id,
        csrf_token="csrf-sec-1",
        user=UserContext(
            subject="user-1",
            issuer="https://auth.example.test",
            client_id="client-1",
            session_id="sid-1",
            session_expires_at=now + timedelta(hours=2),
        ),
        tokens=OAuthTokens(
            access_token="at-1",
            token_type="Bearer",
            refresh_token="rt-1",
            expires_in=300,
            obtained_at=now - timedelta(minutes=10),
        ),
        expires_at=now + timedelta(hours=2),
        created_at=now,
        token_generation=1,
    )


def test_sec01_sec03_sec04_ed25519_only_no_hs256_and_no_secret_only() -> None:
    """SEC-01/SEC-03/SEC-04: Ed25519 proof works; HS256 & client_secret-only are rejected."""
    priv = _gen_ed25519_jwk()
    token, binding = sign_refresh_recovery_proof(
        client_id="client-1",
        operation_id="op-1234567890123456",
        refresh_token="rt-1",
        instance_private_jwk=priv,
    )
    assert binding.startswith("ed25519:")
    pub = jwk.OKPKey.import_key(priv)
    decoded = jwt.decode(token, pub, algorithms=["Ed25519"])
    assert decoded.header["alg"] == "Ed25519"
    assert decoded.claims["op"] == "refresh_recovery"

    # SEC-03 / SEC-04: without instance_private_jwk, signing MUST fail (no HS256 fallback)
    with pytest.raises(CredentialsError):
        sign_refresh_recovery_proof(
            client_id="client-1",
            operation_id="op-1234567890123456",
            refresh_token="rt-1",
            instance_private_jwk=None,
        )

    pending = InMemoryPendingAuthorizationStore()
    cfg_no_key = AuthConfig(
        issuer="https://auth.example.test",
        client_id="client-1",
        client_type="confidential",
        client_secret=SecretValue("super-secret"),
    )
    assert can_sign_recovery_proof(cfg_no_key) is False
    oauth_no_key = OAuthClient(
        cfg_no_key, None, _DummyDiscovery(supported=True), pending  # type: ignore[arg-type]
    )
    assert oauth_no_key.supports_refresh_recovery() is False

    cfg_with_key = AuthConfig(
        issuer="https://auth.example.test",
        client_id="client-1",
        client_type="confidential",
        client_secret=SecretValue("super-secret"),
        instance_private_jwk=priv,
    )
    assert can_sign_recovery_proof(cfg_with_key) is True
    oauth_with_key = OAuthClient(
        cfg_with_key, None, _DummyDiscovery(supported=True), pending  # type: ignore[arg-type]
    )
    assert oauth_with_key.supports_refresh_recovery() is True


def test_sec10_normal_refresh_without_registered_key(tmp_path: Path) -> None:
    """SEC-10: Client without Ed25519 key performs normal refresh without Recovery headers."""
    store = FileSessionStore(tmp_path / "sessions", encryption_key=b"s" * 32)
    sess = _expired_session()
    store.create(sess)

    cfg = AuthConfig(
        issuer="https://auth.example.test",
        client_id="client-1",
        client_type="confidential",
        client_secret=SecretValue("super-secret"),
        instance_private_jwk=None,
    )
    oauth = _TrackingOAuth(supported=True)
    mgr = SessionManager(cfg, store, _StubValidator(), oauth)  # type: ignore[arg-type]
    updated, _ = mgr.authenticate(sess.id)
    assert updated.tokens.refresh_token == "rt-2"
    assert len(oauth.calls) == 1
    assert oauth.calls[0]["idempotency_key"] is None
    assert oauth.calls[0]["recovery_proof"] is None


def test_sec12_no_unsafe_fallback_when_recovery_started(tmp_path: Path) -> None:
    """SEC-12: Once operation_id is persisted, never fall back to normal refresh."""
    store = FileSessionStore(tmp_path / "sessions", encryption_key=b"s" * 32)
    sess = _expired_session()
    store.create(sess)

    claim = store.begin_rotation(
        sess.id,
        owner="dead-worker",
        old_refresh_digest=refresh_token_digest("rt-1"),
        lease_ttl_seconds=0,
        operation_id="op-persisted-recovery-1234567890",
        source_generation=1,
        protocol_version="1.0",
    )
    assert claim.status == "acquired"

    # Case 1: Key unavailable on restart -> fail closed (CredentialsError), not normal refresh
    cfg_missing_key = AuthConfig(
        issuer="https://auth.example.test",
        client_id="client-1",
        client_type="confidential",
        client_secret=SecretValue("super-secret"),
        instance_private_jwk=None,
        timeout=0.02,
        refresh_lock_ttl_seconds=0.05,
    )
    oauth = _TrackingOAuth(supported=True)
    mgr_no_key = SessionManager(cfg_missing_key, store, _StubValidator(), oauth)  # type: ignore[arg-type]
    with pytest.raises(CredentialsError):
        mgr_no_key.authenticate(sess.id)
    assert oauth.calls == []

    # Wait for lease to expire before next process picks up the persisted operation_id
    import time

    time.sleep(0.06)

    # Case 2: Discovery flips to unsupported while pending -> still sends persisted operation_id
    priv = _gen_ed25519_jwk()
    cfg_with_key = AuthConfig(
        issuer="https://auth.example.test",
        client_id="client-1",
        client_type="confidential",
        client_secret=SecretValue("super-secret"),
        instance_private_jwk=priv,
    )
    oauth_unsupported = _TrackingOAuth(supported=False)
    mgr_disc_off = SessionManager(
        cfg_with_key,
        store,
        _StubValidator(),  # type: ignore[arg-type]
        oauth_unsupported,  # type: ignore[arg-type]
    )
    recovered, _ = mgr_disc_off.authenticate(sess.id)
    assert recovered.tokens.refresh_token == "rt-2"
    assert len(oauth_unsupported.calls) == 1
    assert oauth_unsupported.calls[0]["idempotency_key"] == "op-persisted-recovery-1234567890"
    assert oauth_unsupported.calls[0]["recovery_proof"] is not None
