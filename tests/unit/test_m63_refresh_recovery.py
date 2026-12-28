"""Unit & multiprocess crash-recovery tests for M6.3 Refresh Recovery in lybkov-auth 0.3.0."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from lybkov_auth import AuthConfig, SecretValue
from lybkov_auth.exceptions import (
    AuthUnavailableError,
    OAuthFlowError,
    RateLimitError,
    SessionExpiredError,
)
from lybkov_auth.models.common import utcnow
from lybkov_auth.models.session import LocalSession
from lybkov_auth.models.tokens import OAuthTokens
from lybkov_auth.models.user import AccessDecision, UserContext
from lybkov_auth.sessions.manager import AsyncSessionManager, SessionManager
from lybkov_auth.storage import (
    AsyncSQLAlchemyStorage,
    FileSessionStore,
    InMemorySessionStore,
    SQLAlchemyStorage,
    SQLiteStorage,
    build_sqlalchemy_metadata,
)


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


class _AsyncStubValidator:
    async def require(self, access_token: str, **_kwargs: Any) -> AccessDecision:
        return _StubValidator().require(access_token)


class _RecoveryOAuth:
    def __init__(self, *, server_supported: bool = True) -> None:
        self.server_supported = server_supported
        self.calls: list[dict[str, Any]] = []
        self.fail_sequence: list[Exception] = []
        self.server_ops: dict[str, OAuthTokens] = {}
        self.used_tokens: set[str] = set()
        self.revoked_family = False

    def supports_refresh_recovery(self) -> bool:
        return self.server_supported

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
        if self.fail_sequence:
            raise self.fail_sequence.pop(0)
        if self.revoked_family:
            raise OAuthFlowError("invalid_grant", status_code=400)
        if idempotency_key and idempotency_key in self.server_ops:
            return self.server_ops[idempotency_key]
        if refresh_token in self.used_tokens:
            self.revoked_family = True
            raise OAuthFlowError("invalid_grant", status_code=400)
        self.used_tokens.add(refresh_token)
        toks = OAuthTokens(
            access_token=f"at-{len(self.calls)}",
            token_type="Bearer",
            expires_in=300,
            refresh_token=f"rt-{len(self.calls) + 1}",
            obtained_at=utcnow(),
        )
        if idempotency_key:
            self.server_ops[idempotency_key] = toks
        return toks


class _AsyncRecoveryOAuth(_RecoveryOAuth):
    async def supports_refresh_recovery(self) -> bool:  # type: ignore[override]
        return self.server_supported

    async def refresh_tokens(  # type: ignore[override]
        self,
        refresh_token: str,
        *,
        scopes: tuple[str, ...] | None = None,
        idempotency_key: str | None = None,
        recovery_proof: str | None = None,
    ) -> OAuthTokens:
        return super().refresh_tokens(
            refresh_token,
            scopes=scopes,
            idempotency_key=idempotency_key,
            recovery_proof=recovery_proof,
        )


def _make_config(
    *,
    client_type: str = "confidential",
    secret: str | None = "sec-1234567890",  # noqa: S107
    with_key: bool = True,
) -> AuthConfig:
    from joserfc import jwk as _jwk

    method = "client_secret_basic" if client_type == "confidential" else "none"
    priv_jwk = (
        dict(_jwk.OKPKey.generate_key("Ed25519").as_dict(private=True))
        if client_type == "confidential" and with_key
        else None
    )
    return AuthConfig(
        issuer="https://auth.example.test",
        client_id="client-1",
        client_secret=SecretValue(secret) if secret else None,
        client_type=client_type,  # type: ignore[arg-type]
        token_endpoint_auth_method=method,  # type: ignore[arg-type]
        instance_private_jwk=priv_jwk,
        refresh_recovery_max_attempts=3,
        refresh_recovery_backoff_base_seconds=0.01,
        refresh_recovery_backoff_max_seconds=0.02,
        timeout=0.1,
        refresh_lock_ttl_seconds=0.2,
    )


def _make_expired_access_session(session_id: str = "sess-1", rt: str = "rt-1") -> LocalSession:
    now = utcnow()
    return LocalSession(
        id=session_id,
        csrf_token="csrf-1",
        user=UserContext(
            subject="user-1",
            issuer="https://auth.example.test",
            client_id="client-1",
            session_id="sid-1",
            session_expires_at=now + timedelta(hours=1),
        ),
        tokens=OAuthTokens(
            access_token="at-old",
            token_type="Bearer",
            expires_in=1,
            refresh_token=rt,
            obtained_at=now - timedelta(minutes=10),
        ),
        created_at=now - timedelta(minutes=10),
        expires_at=now + timedelta(hours=1),
        version=1,
        token_generation=1,
    )


def test_rr_t67_memory_storage_not_durable_by_default() -> None:
    mem_default = InMemorySessionStore()
    assert mem_default.supports_durable_refresh_recovery is False
    oauth = _RecoveryOAuth(server_supported=True)
    mgr = SessionManager(_make_config(), mem_default, _StubValidator(), oauth)  # type: ignore[arg-type]
    sess = _make_expired_access_session()
    mem_default.create(sess)
    mgr.authenticate(sess.id)
    assert len(oauth.calls) == 1
    assert oauth.calls[0]["idempotency_key"] is None

    # Opt-in in-memory test mode enables Refresh Recovery in-process
    mem_opt = InMemorySessionStore(allow_in_memory_recovery=True)
    assert mem_opt.supports_durable_refresh_recovery is True
    oauth2 = _RecoveryOAuth(server_supported=True)
    mgr2 = SessionManager(_make_config(), mem_opt, _StubValidator(), oauth2)  # type: ignore[arg-type]
    sess2 = _make_expired_access_session("sess-2", "rt-2")
    mem_opt.create(sess2)
    updated, _ = mgr2.authenticate(sess2.id)
    assert oauth2.calls[0]["idempotency_key"] is not None
    assert oauth2.calls[0]["recovery_proof"] is not None
    assert updated.token_generation == 2


def test_rr_t55_t56_429_5xx_preserves_operation_id_and_recovers(tmp_path: Path) -> None:
    store = FileSessionStore(tmp_path / "sessions.json", encryption_key=b"k" * 32)
    oauth = _RecoveryOAuth(server_supported=True)
    oauth.fail_sequence = [
        RateLimitError("429", retry_after=0.01),
        AuthUnavailableError("503"),
    ]
    mgr = SessionManager(_make_config(), store, _StubValidator(), oauth)  # type: ignore[arg-type]
    sess = _make_expired_access_session()
    store.create(sess)

    updated, _ = mgr.authenticate(sess.id)
    assert len(oauth.calls) == 3
    op_ids = {c["idempotency_key"] for c in oauth.calls}
    assert len(op_ids) == 1
    assert next(iter(op_ids)) is not None
    assert updated.tokens.refresh_token == "rt-4"
    assert updated.token_generation == 2


def test_rr_t47_t53_real_subprocess_crash_recovery_file_and_sqlite(tmp_path: Path) -> None:
    """Real subprocesses killed via os._exit(1) mid-refresh recover via File & SQLite."""
    for kind, store_path in (
        ("file", tmp_path / "sess_file.json"),
        ("sqlite", tmp_path / "sess.db"),
    ):
        server_state_path = tmp_path / f"server_{kind}.json"
        server_state_path.write_text(json.dumps({"ops": {}, "used": []}), encoding="utf-8")

        store: Any = (
            FileSessionStore(store_path, encryption_key=b"s" * 32)
            if kind == "file"
            else SQLiteStorage(store_path, encryption_key=b"s" * 32)
        )
        sess = _make_expired_access_session(f"sess-{kind}", "rt-init")
        store.create(sess)

        # Worker 1: acquires rotation, calls server (rotates rt-init -> rt-new), then os._exit(1)
        worker_code = f"""
import json, os, sys
from datetime import timedelta
from pathlib import Path
from lybkov_auth import AuthConfig, SecretValue
from lybkov_auth.models.common import utcnow
from lybkov_auth.models.tokens import OAuthTokens
from lybkov_auth.models.user import AccessDecision, UserContext
from lybkov_auth.sessions.manager import SessionManager
from lybkov_auth.storage import FileSessionStore, SQLiteStorage

kind = {kind!r}
store_path = {str(store_path)!r}
server_path = Path({str(server_state_path)!r})
crash_after_server = sys.argv[1] == "crash"

class FileBackedFakeOAuth:
    def supports_refresh_recovery(self): return True
    def refresh_tokens(self, rt, *, scopes=None, idempotency_key=None, recovery_proof=None):
        st = json.loads(server_path.read_text())
        assert idempotency_key is not None and recovery_proof is not None
        if idempotency_key in st["ops"]:
            tok = st["ops"][idempotency_key]
            return OAuthTokens(
                access_token=tok["at"],
                token_type="Bearer",
                expires_in=300,
                refresh_token=tok["rt"],
                obtained_at=utcnow(),
            )
        if rt in st["used"]:
            raise RuntimeError("REPLAY_DETECTED_FAMILY_REVOKED")
        st["used"].append(rt)
        tok = {{"at": "at-recovered", "rt": "rt-recovered"}}
        st["ops"][idempotency_key] = tok
        server_path.write_text(json.dumps(st))
        if crash_after_server:
            os._exit(1)
        return OAuthTokens(
            access_token=tok["at"],
            token_type="Bearer",
            expires_in=300,
            refresh_token=tok["rt"],
            obtained_at=utcnow(),
        )

class V:
    def require(self, at, **_):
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

st = (
    FileSessionStore(store_path, encryption_key=b"s" * 32)
    if kind == "file"
    else SQLiteStorage(store_path, encryption_key=b"s" * 32)
)
from joserfc import jwk as _jwk
_worker_jwk = dict(_jwk.OKPKey.generate_key("Ed25519").as_dict(private=True))
cfg = AuthConfig(
    issuer="https://auth.example.test",
    client_id="client-1",
    client_secret=SecretValue("sec-1234567890"),
    instance_private_jwk=_worker_jwk,
    timeout=0.05,
    refresh_lock_ttl_seconds=0.1,
)
mgr = SessionManager(cfg, st, V(), FileBackedFakeOAuth())
updated, _ = mgr.authenticate("sess-" + kind)
print("OK:" + updated.tokens.refresh_token + ":" + str(updated.token_generation))
"""
        env = dict(os.environ)
        p1 = subprocess.run(  # noqa: S603
            [sys.executable, "-c", worker_code, "crash"],
            env=env,
            capture_output=True,
            text=True,
        )
        assert p1.returncode != 0
        # Wait for short lease (0.1s) to expire
        time.sleep(0.2)

        # Spawn Worker 2: recovers exact same operation_id without triggering replay!
        p2 = subprocess.run(  # noqa: S603
            [sys.executable, "-c", worker_code, "ok"],
            env=env,
            capture_output=True,
            text=True,
        )
        assert p2.returncode == 0, p2.stderr
        assert "OK:rt-recovered:2" in p2.stdout


@pytest.mark.asyncio
async def test_rr_t64_t65_t72_sqlalchemy_sync_async_recovery() -> None:
    import sqlalchemy as sa
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.orm import sessionmaker

    metadata, _tables = build_sqlalchemy_metadata()
    sync_engine = sa.create_engine("sqlite:///:memory:")
    metadata.create_all(sync_engine)
    sa_sync = SQLAlchemyStorage(sessionmaker(bind=sync_engine), encryption_key=b"s" * 32)
    assert sa_sync.supports_durable_refresh_recovery is True
    sess = _make_expired_access_session("sess-sa-sync", "rt-sa-1")
    sa_sync.create(sess)
    oauth = _RecoveryOAuth(server_supported=True)
    mgr = SessionManager(_make_config(), sa_sync, _StubValidator(), oauth)  # type: ignore[arg-type]
    updated, _ = mgr.authenticate(sess.id)
    assert updated.token_generation == 2
    assert oauth.calls[0]["idempotency_key"] is not None

    async_engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with async_engine.begin() as conn:
        await conn.run_sync(metadata.create_all)
    sa_async = AsyncSQLAlchemyStorage(
        async_sessionmaker(bind=async_engine, expire_on_commit=False),
        encryption_key=b"s" * 32,
    )
    assert sa_async.supports_durable_refresh_recovery is True
    sess_a = _make_expired_access_session("sess-sa-async", "rt-sa-a1")
    await sa_async.create(sess_a)
    oauth_a = _AsyncRecoveryOAuth(server_supported=True)
    mgr_a = AsyncSessionManager(_make_config(), sa_async, _AsyncStubValidator(), oauth_a)  # type: ignore[arg-type]
    updated_a, _ = await mgr_a.authenticate(sess_a.id)
    assert updated_a.token_generation == 2
    assert oauth_a.calls[0]["idempotency_key"] is not None
    await async_engine.dispose()


def test_rr_t88_t91_backward_compat_m41_and_021_session_migration() -> None:
    # 0.2.1 session JSON without token_generation loads cleanly with default 1
    old_payload = _make_expired_access_session().to_dict()
    old_payload.pop("token_generation", None)
    migrated = LocalSession.from_dict(old_payload)
    assert migrated.token_generation == 1

    # M4.1 server (refresh_recovery_supported=False) falls back to legacy refresh
    store = InMemorySessionStore(allow_in_memory_recovery=True)
    store.create(migrated)
    oauth = _RecoveryOAuth(server_supported=False)
    mgr = SessionManager(_make_config(), store, _StubValidator(), oauth)  # type: ignore[arg-type]
    updated, _ = mgr.authenticate(migrated.id)
    assert oauth.calls[0]["idempotency_key"] is None
    assert updated.token_generation == 2

    # Confirmed OAuthFlowError deletes session and raises SessionExpiredError
    oauth_bad = _RecoveryOAuth(server_supported=True)
    oauth_bad.fail_sequence = [OAuthFlowError("invalid_grant", status_code=400)]
    sess_bad = _make_expired_access_session("sess-bad", "rt-bad")
    store.create(sess_bad)
    mgr_bad = SessionManager(_make_config(), store, _StubValidator(), oauth_bad)  # type: ignore[arg-type]
    with pytest.raises(SessionExpiredError):
        mgr_bad.authenticate(sess_bad.id)
    assert store.get(sess_bad.id) is None
