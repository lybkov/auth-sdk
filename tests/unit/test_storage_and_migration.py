"""Tests for storage adapters, locks, and migration from auth-sdk (T45-T49, T59, T60)."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest

from lybkov_auth import (
    FileCredentialsStore,
    InMemoryCredentialsStore,
    InMemoryLock,
    InMemorySessionStore,
    LocalSession,
    OAuthTokens,
    RegistrationState,
    StateConflictError,
    StorageError,
    UserContext,
    migrate_credentials_file,
)
from lybkov_auth.credentials import generate_instance_keypair
from lybkov_auth.models.common import utcnow
from lybkov_auth.storage import SessionStore


def test_memory_and_file_storage_with_cas_and_symlink_protection_t45_t46_t49(
    tmp_path: Path,
) -> None:
    mem = InMemoryCredentialsStore()
    priv, _ = generate_instance_keypair()
    mem.save(RegistrationState(app_id="example", instance_private_jwk=priv, client_id="c1"))
    loaded = mem.load()
    assert loaded is not None and loaded.client_id == "c1"

    file_path = tmp_path / "creds.json"
    fstore = FileCredentialsStore(file_path, encryption_key=b"f" * 32)
    fstore.save(RegistrationState(app_id="example", instance_private_jwk=priv, client_id="c1"))
    assert (file_path.stat().st_mode & 0o777) == 0o600
    with pytest.raises(StateConflictError):
        fstore.save(RegistrationState(app_id="example", client_id="c2"), expected_version=99)

    symlink_path = tmp_path / "link.json"
    symlink_path.symlink_to(file_path)
    with pytest.raises(StorageError):
        FileCredentialsStore(symlink_path, encryption_key=b"f" * 32).load()

    lock = InMemoryLock()
    assert lock.acquire("k1", "owner-1", 5.0) is True
    assert lock.acquire("k1", "owner-2", 5.0) is False
    assert lock.release("k1", "owner-2") is False
    assert lock.release("k1", "owner-1") is True
    assert lock.acquire("k1", "owner-2", 5.0) is True


def test_custom_session_adapter_protocol_t48() -> None:
    class CustomSessionStore:
        def __init__(self) -> None:
            self._base = InMemorySessionStore()

        def create(self, session: LocalSession) -> None:
            self._base.create(session)

        def get(self, session_id: str) -> LocalSession | None:
            return self._base.get(session_id)

        def replace(self, session: LocalSession, *, expected_version: int) -> bool:
            return self._base.replace(session, expected_version=expected_version)

        def delete(self, session_id: str) -> None:
            self._base.delete(session_id)

        def revoke_matching(self, subject: str | None, sid: str | None) -> int:
            return self._base.revoke_matching(subject, sid)

        def begin_rotation(self, session_id: str, **kw: object) -> object:
            return self._base.begin_rotation(session_id, **kw)  # type: ignore[arg-type]

        def complete_rotation(self, session_id: str, **kw: object) -> bool:
            return self._base.complete_rotation(session_id, **kw)  # type: ignore[arg-type]

        def abandon_rotation(self, session_id: str, *, owner: str) -> None:
            self._base.abandon_rotation(session_id, owner=owner)

    store: SessionStore = CustomSessionStore()  # type: ignore[assignment]
    now = utcnow()
    sess = LocalSession(
        id="s1",
        csrf_token="c1",
        user=UserContext(subject="u1", session_expires_at=now + timedelta(hours=1)),
        tokens=OAuthTokens(access_token="at", token_type="Bearer", expires_in=300),
        created_at=now,
        expires_at=now + timedelta(hours=1),
    )
    store.create(sess)
    assert store.get("s1") is not None


def test_migrate_legacy_auth_sdk_credentials_file_t59(tmp_path: Path) -> None:
    legacy_path = tmp_path / "legacy_registration.json"
    target_path = tmp_path / "lybkov_credentials.json"
    priv, _ = generate_instance_keypair()
    legacy_doc = {
        "app_id": "example",
        "instance_private_jwk": priv,
        "pending_instance_private_jwk": {},
        "previous_instance_private_jwk": {},
        "pending_rotation_challenge_id": None,
        "pending_rotation_id": None,
        "version": 4,
        "request_id": "req-legacy-1",
        "request_type": "registration",
        "status": "approved",
        "oauth_client_id": "oauth-uuid-1",
        "challenge_id": "chal-1",
        "client_id": "legacy-client-id",
        "credentials_oauth_client_id": "oauth-uuid-1",
        "client_secret": "legacy-test-val",  # gitleaks:allow
        "approved_scopes": ["openid", "profile"],
        "approved_permissions": ["items.read"],
    }
    legacy_path.write_text(json.dumps(legacy_doc), encoding="utf-8")

    res1 = migrate_credentials_file(legacy_path, target_path, encryption_key=b"f" * 32)
    assert res1.status == "migrated"
    assert res1.client_id == "legacy-client-id"
    assert legacy_path.exists()  # source preserved!

    # Idempotent second run
    res2 = migrate_credentials_file(legacy_path, target_path, encryption_key=b"f" * 32)
    assert res2.status == "already_migrated"

    loaded = FileCredentialsStore(target_path, encryption_key=b"f" * 32).load()
    assert loaded is not None
    assert loaded.client_id == "legacy-client-id"
    assert loaded.client_secret is not None
    assert loaded.client_secret.get_secret_value() == "legacy-test-val"
