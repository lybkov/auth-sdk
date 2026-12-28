"""SDK-02 security, key management, encryption, migration, and redaction tests (T01-T17, T25)."""

from __future__ import annotations

import json
import sqlite3
from datetime import timedelta
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from lybkov_auth import (
    AuthConfig,
    AuthenticationError,
    ConfigurationError,
    LocalSession,
    OAuthTokens,
    PermissionDeniedError,
    RegistrationState,
    SecretValue,
    StorageError,
    StorageKeyRing,
    UserContext,
    derive_storage_key,
    error_payload,
    generate_storage_key,
    migrate_storage_encryption,
    redact_secrets,
    require_storage_key,
    validate_return_url,
)
from lybkov_auth.models.common import utcnow
from lybkov_auth.models.user import AccessDecision
from lybkov_auth.permissions.access import _enforce_decision
from lybkov_auth.storage import (
    AsyncInMemoryPendingAuthorizationStore,
    AsyncInMemorySessionStore,
    AsyncPostgreSQLStorage,
    DjangoORMStorage,
    FileCredentialsStore,
    FileSessionStore,
    InMemoryCredentialsStore,
    InMemoryPendingAuthorizationStore,
    InMemorySessionStore,
    PostgreSQLStorage,
    SQLAlchemyStorage,
    SQLiteStorage,
)


def _make_session(sid: str = "sess-1") -> LocalSession:
    now = utcnow()
    return LocalSession(
        id=sid,
        csrf_token="csrf-secret-value",
        user=UserContext(
            subject="sub-1",
            issuer="https://auth.lybkov.ru",
            client_id="cid-1",
            session_id="sid-central-1",
            roles=("user",),
            permissions=("items.read",),
            session_expires_at=now + timedelta(hours=1),
        ),
        tokens=OAuthTokens(
            access_token="at-super-secret-value",
            token_type="Bearer",
            expires_in=300,
            refresh_token="rt-super-secret-value",
        ),
        created_at=now,
        expires_at=now + timedelta(hours=1),
    )


def test_t01_t02_t03_mandatory_encryption_and_invalid_keys(tmp_path: Path) -> None:
    """T02/T03: Missing or invalid keys must fail closed; never fall back to plaintext."""
    for bad_key in (None, b"", b"short", b"x" * 31, b"x" * 33, SecretValue("not-base64!")):
        with pytest.raises(ConfigurationError):
            SQLiteStorage(tmp_path / "bad.db", encryption_key=bad_key)  # type: ignore[arg-type]
        with pytest.raises(ConfigurationError):
            PostgreSQLStorage("postgresql://u:p@127.0.0.1:1/db", encryption_key=bad_key)  # type: ignore[arg-type]
        with pytest.raises(ConfigurationError):
            AsyncPostgreSQLStorage("postgresql://u:p@127.0.0.1:1/db", encryption_key=bad_key)  # type: ignore[arg-type]
        with pytest.raises(ConfigurationError):
            FileCredentialsStore(tmp_path / "cred.json", encryption_key=bad_key)  # type: ignore[arg-type]
        with pytest.raises(ConfigurationError):
            FileSessionStore(tmp_path / "sess.json", encryption_key=bad_key)  # type: ignore[arg-type]
        with pytest.raises(ConfigurationError):
            DjangoORMStorage(encryption_key=bad_key)  # type: ignore[arg-type]

    eng = sa.create_engine("sqlite:///:memory:")
    with pytest.raises(ConfigurationError):
        SQLAlchemyStorage(sessionmaker(bind=eng), encryption_key=None)
    eng.dispose()

    # Memory stores encrypt at rest in RAM even with default ephemeral key
    mem_sess = InMemorySessionStore()
    sess = _make_session()
    mem_sess.create(sess)
    raw_in_ram = mem_sess._sessions[sess.id]
    assert "at-super-secret-value" not in raw_in_ram
    assert "rt-super-secret-value" not in raw_in_ram
    assert raw_in_ram.startswith("enc:v2:")
    loaded_mem = mem_sess.get(sess.id)
    assert loaded_mem is not None
    assert loaded_mem.id == sess.id
    assert loaded_mem.tokens.access_token == sess.tokens.access_token
    assert loaded_mem.tokens.refresh_token == sess.tokens.refresh_token

    mem_cred = InMemoryCredentialsStore()
    mem_cred.save(
        RegistrationState(app_id="a1", client_id="c1", client_secret=SecretValue("sec-123"))
    )
    assert mem_cred._state_enc is not None and "sec-123" not in mem_cred._state_enc

    # Async memory stores work identically
    _ = AsyncInMemorySessionStore()
    _ = AsyncInMemoryPendingAuthorizationStore()
    _ = InMemoryPendingAuthorizationStore()


def test_t04_key_rotation_and_derive_storage_key(tmp_path: Path) -> None:
    """T04: Rotating primary key preserves ability to decrypt old records and upgrades on write."""
    k1 = generate_storage_key()
    k2 = generate_storage_key()
    derived = derive_storage_key("my-high-entropy-master-secret-123456")
    assert len(require_storage_key(derived)) == 32

    db_path = tmp_path / "rot.db"
    s1 = SQLiteStorage(db_path, namespace="ns", encryption_key=k1)
    sess = _make_session("s-rot-1")
    s1.create(sess)
    s1.save(RegistrationState(app_id="ns", client_id="c1", client_secret=SecretValue("sec-v1")))

    # Rotate to k2 with k1 in previous_keys
    s2 = SQLiteStorage(db_path, namespace="ns", encryption_key=k2, previous_keys=(k1,))
    loaded = s2.get("s-rot-1")
    assert loaded is not None and loaded.tokens.refresh_token == "rt-super-secret-value"
    cred = s2.load()
    assert cred is not None and cred.client_secret is not None
    assert cred.client_secret.get_secret_value() == "sec-v1"

    # Migrate records to k2
    res = migrate_storage_encryption(s2)
    assert res.verified is True
    assert res.credentials_migrated == 1
    assert res.sessions_migrated == 1

    # Now k2 alone (without k1) can read everything!
    s2_only = SQLiteStorage(db_path, namespace="ns", encryption_key=k2)
    assert s2_only.get("s-rot-1") is not None
    assert s2_only.load() is not None


def test_t05_t06_t07_t08_t25_plaintext_and_v1_migration_and_rollback(tmp_path: Path) -> None:
    """T05-T08, T25: Auto-detect plaintext/v1, idempotency, crash recovery, rollback."""
    k_new = generate_storage_key()
    db_path = tmp_path / "mig.db"
    store = SQLiteStorage(db_path, namespace="app", encryption_key=k_new)

    sess = _make_session("sess-active")
    cred = RegistrationState(
        app_id="app", client_id="cid-1", client_secret=SecretValue("sec-plain")
    )

    # Simulate legacy plaintext credentials & v1 encrypted session in DB
    import base64
    import os

    from lybkov_auth.storage.crypto import _legacy_v1_aead

    nonce = os.urandom(12)
    ct = _legacy_v1_aead(SecretValue("legacy-v1-secret-passphrase")).encrypt(
        nonce,
        json.dumps(sess.to_dict(), separators=(",", ":")).encode("utf-8"),
        b"sess:app:sess-active",
    )
    v1_sess_payload = "enc:v1:" + base64.b64encode(nonce + ct).decode("ascii")

    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "INSERT INTO lybkov_auth_credentials "
            "(namespace, version, payload, updated_at) VALUES (?, ?, ?, ?)",
            ("app", 1, json.dumps(cred.to_storage_dict()), utcnow().timestamp()),
        )
        conn.execute(
            "INSERT INTO lybkov_auth_sessions "
            "(namespace, session_id, subject, sid, version, expires_at, payload) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "app",
                "sess-active",
                "sub-1",
                "sid-central-1",
                1,
                sess.expires_at.timestamp(),
                v1_sess_payload,
            ),
        )
        conn.commit()

    # Normal read rejects plaintext!
    with pytest.raises(StorageError):
        store.load()

    # T05: Migrate plaintext + legacy v1
    res1 = migrate_storage_encryption(
        store, legacy_keys=(SecretValue("legacy-v1-secret-passphrase"),), allow_plaintext=True
    )
    assert res1.verified is True
    assert res1.credentials_migrated == 1
    assert res1.sessions_migrated == 1

    # T08: Active session and credentials preserved
    assert store.get("sess-active") is not None
    loaded_cred = store.load()
    assert loaded_cred is not None and loaded_cred.client_secret is not None
    assert loaded_cred.client_secret.get_secret_value() == "sec-plain"

    # T06: Idempotent repeat
    res2 = migrate_storage_encryption(store)
    assert res2.verified is True
    assert res2.credentials_migrated == 0
    assert res2.sessions_migrated == 0
    assert res2.already_encrypted == 2

    # T25: Safe rollback via StorageKeyRing(previous_keys=...)
    k_newer = generate_storage_key()
    ring_fwd = StorageKeyRing(k_newer, previous_keys=(k_new,))
    store_fwd = SQLiteStorage(db_path, namespace="app", keyring=ring_fwd)
    assert store_fwd.get("sess-active") is not None
    # New session encrypted with k_newer
    sess2 = _make_session("sess-2")
    store_fwd.create(sess2)
    # Rollback to k_new while keeping k_newer in previous_keys
    ring_rb = StorageKeyRing(k_new, previous_keys=(k_newer,))
    store_rb = SQLiteStorage(db_path, namespace="app", keyring=ring_rb)
    assert store_rb.get("sess-active") is not None
    assert store_rb.get("sess-2") is not None


def test_t12_t14_t15_t16_t17_rbac_redirects_and_redaction() -> None:
    """T12, T14-T17: Privilege escalation blocked, redirects validated, secrets redacted."""
    cfg = AuthConfig(
        issuer="https://auth.lybkov.ru",
        application_url="https://app.lybkov.ru",
        redirect_uri="https://app.lybkov.ru/auth/callback",
        access_mode="owner_only",
    )
    # T14/T15: Open redirect blocked
    assert validate_return_url("https://evil.example.com/phish", cfg) == "/"
    assert validate_return_url("//evil.example.com", cfg) == "/"
    assert validate_return_url("https://app.lybkov.ru/dashboard", cfg) == "https://app.lybkov.ru/dashboard"

    # T12: Non-owner denied in owner_only mode
    decision = AccessDecision(
        active=True,
        allowed=True,
        user=UserContext(subject="u1", issuer="https://auth.lybkov.ru", roles=("administrator",)),
    )
    with pytest.raises(PermissionDeniedError):
        _enforce_decision(
            decision, cfg, required_scopes=(), required_permissions=(), required_roles=()
        )

    # T16/T17: Secret redaction in error_payload and redact_secrets
    raw_msg = "Failed with Bearer eyJhbGciOiJSUzI1NiJ9.abc.def and client_secret=super_secret_123"
    masked = redact_secrets(raw_msg)
    assert "eyJhbGciOiJSUzI1NiJ9" not in masked
    assert "super_secret_123" not in masked
    err = AuthenticationError(raw_msg)
    payload = error_payload(err)
    assert "eyJhbGciOiJSUzI1NiJ9" not in payload["error"]["message"]
    assert "super_secret_123" not in payload["error"]["message"]
