"""Tests for CustomDirectorySessionStore security, atomicity, concurrency, and recovery."""

from __future__ import annotations

import threading
import time
from datetime import timedelta
from pathlib import Path

import pytest

from lybkov_auth.exceptions import StorageError
from lybkov_auth.models.common import utcnow
from lybkov_auth.models.session import LocalSession, OAuthTokens, UserContext
from lybkov_auth.storage.interfaces import refresh_token_digest
from tests.integration.custom_storage_example import CustomDirectorySessionStore


def _make_session(
    session_id: str = "sess-1",
    refresh_token: str = "rt-initial",  # noqa: S107
    *,
    subject: str = "user-1",
    sid: str = "auth-sid-1",
    expired: bool = False,
) -> LocalSession:
    now = utcnow()
    exp = now - timedelta(seconds=10) if expired else now + timedelta(hours=1)
    return LocalSession(
        id=session_id,
        csrf_token=f"csrf-{session_id}",
        user=UserContext(
            subject=subject,
            issuer="https://auth.example.test",
            client_id="app-client-1",
            session_id=sid,
            session_expires_at=exp,
        ),
        tokens=OAuthTokens(
            access_token="at-secret-value",
            token_type="Bearer",
            expires_in=300,
            refresh_token=refresh_token,
            id_token="id-secret-value",
            obtained_at=now,
        ),
        created_at=now,
        expires_at=exp,
        version=1,
    )


def _updated_session(sess: LocalSession, new_rt: str) -> LocalSession:
    now = utcnow()
    return LocalSession(
        id=sess.id,
        csrf_token=sess.csrf_token,
        user=sess.user,
        tokens=OAuthTokens(
            access_token="at-2",
            token_type="Bearer",
            expires_in=300,
            refresh_token=new_rt,
            id_token="id-2",
            obtained_at=now,
        ),
        created_at=sess.created_at,
        expires_at=sess.expires_at,
        version=sess.version + 1,
        token_generation=sess.token_generation + 1,
    )


def test_custom_store_encrypts_tokens_at_rest(tmp_path: Path) -> None:
    store = CustomDirectorySessionStore(tmp_path, encryption_key=b"k" * 32)
    sess = _make_session(refresh_token="rt-plaintext-secret")
    store.create(sess)

    files = list(tmp_path.glob("*.json"))
    assert len(files) == 1
    raw_text = files[0].read_text(encoding="utf-8")
    assert "rt-plaintext-secret" not in raw_text
    assert "at-secret-value" not in raw_text
    assert "enc:v1:" in raw_text

    wrong_store = CustomDirectorySessionStore(tmp_path, encryption_key=b"w" * 32)
    with pytest.raises(StorageError):
        wrong_store.get(sess.id)


def test_custom_store_normal_rotation_and_crash_recovery(tmp_path: Path) -> None:
    store = CustomDirectorySessionStore(tmp_path, encryption_key=b"k" * 32)
    sess = _make_session(refresh_token="rt-1")
    store.create(sess)
    d1 = refresh_token_digest("rt-1")

    # Crash after begin_rotation with short lease
    claim1 = store.begin_rotation(
        sess.id,
        owner="worker-crashed",
        old_refresh_digest=d1,
        lease_ttl_seconds=0.05,
        operation_id="op-crash-1",
        source_generation=1,
    )
    assert claim1.status == "acquired"
    assert claim1.record is not None
    assert claim1.record.operation_id == "op-crash-1"
    assert claim1.record.attempts == 1

    time.sleep(0.08)

    # Recovery worker acquires expired lease and preserves operation_id
    claim2 = store.begin_rotation(
        sess.id,
        owner="worker-recovery",
        old_refresh_digest=d1,
        lease_ttl_seconds=5.0,
        operation_id="op-new-ignored",
        source_generation=1,
    )
    assert claim2.status == "acquired"
    assert claim2.record is not None
    assert claim2.record.operation_id == "op-crash-1"
    assert claim2.record.attempts == 2

    # Old owner cannot complete rotation
    updated = _updated_session(sess, "rt-2")
    assert not store.complete_rotation(
        sess.id, owner="worker-crashed", old_refresh_digest=d1, updated=updated
    )

    # Recovery worker completes rotation atomically
    assert store.complete_rotation(
        sess.id, owner="worker-recovery", old_refresh_digest=d1, updated=updated
    )
    loaded = store.get(sess.id)
    assert loaded is not None
    assert loaded.tokens.refresh_token == "rt-2"
    assert loaded.version == 2

    # Stale digest is rejected
    stale_claim = store.begin_rotation(
        sess.id,
        owner="worker-stale",
        old_refresh_digest=d1,
        lease_ttl_seconds=5.0,
        operation_id="op-stale",
    )
    assert stale_claim.status == "stale"


def test_custom_store_delete_prevents_resurrection_and_syncs_with_rotation(tmp_path: Path) -> None:
    store = CustomDirectorySessionStore(tmp_path, encryption_key=b"k" * 32)
    sess = _make_session(refresh_token="rt-1")
    store.create(sess)
    d1 = refresh_token_digest("rt-1")

    claim = store.begin_rotation(
        sess.id,
        owner="worker-1",
        old_refresh_digest=d1,
        lease_ttl_seconds=5.0,
        operation_id="op-1",
    )
    assert claim.status == "acquired"

    # Session is deleted/revoked before complete_rotation
    store.delete(sess.id)
    assert store.get(sess.id) is None

    updated = _updated_session(sess, "rt-2")
    assert not store.complete_rotation(
        sess.id, owner="worker-1", old_refresh_digest=d1, updated=updated
    )
    assert store.get(sess.id) is None


def test_custom_store_concurrent_rotation_and_revoke(tmp_path: Path) -> None:
    store = CustomDirectorySessionStore(tmp_path, encryption_key=b"k" * 32)
    sess = _make_session(refresh_token="rt-1", subject="sub-conc", sid="sid-conc")
    store.create(sess)
    d1 = refresh_token_digest("rt-1")

    statuses: list[str] = []
    lock = threading.Lock()
    barrier = threading.Barrier(4)

    def _worker(idx: int) -> None:
        barrier.wait()
        claim = store.begin_rotation(
            sess.id,
            owner=f"w-{idx}",
            old_refresh_digest=d1,
            lease_ttl_seconds=5.0,
            operation_id=f"op-{idx}",
        )
        with lock:
            statuses.append(claim.status)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert statuses.count("acquired") == 1
    assert statuses.count("in_progress") == 3

    assert store.revoke_matching(subject="sub-conc", sid=None) == 1
    assert store.get(sess.id) is None
