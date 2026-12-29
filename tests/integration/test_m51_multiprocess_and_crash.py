"""Multiprocess concurrency, lease expiry, fencing, and crash recovery on Redis (R21-R25)."""

from __future__ import annotations

import base64
import multiprocessing
import os
import time
from datetime import timedelta
from uuid import uuid4

import pytest

from lybkov_auth import (
    AuthConfig,
    LocalSession,
    OAuthTokens,
    RedisDistributedLock,
    RedisSessionStore,
    SecretValue,
    UserContext,
)
from lybkov_auth.models.common import utcnow
from lybkov_auth.storage import RedisUnavailableError, refresh_token_digest

REAL_REDIS_URL = os.getenv("LYBKOV_TEST_REDIS_URL", "")
_TEST_STORAGE_KEY = SecretValue(
    base64.urlsafe_b64encode(b"0123456789abcdef0123456789abcdef").decode()
)


def _mp_lock_worker(redis_url: str, namespace: str, key: str, owner: str, q: Any) -> None:
    cfg = AuthConfig(
        issuer="https://auth.example.test",
        client_id="mp-client",
        client_secret=SecretValue("mp-secret-0123456789abcdef0123456789"),
        storage_encryption_key=_TEST_STORAGE_KEY,
    )
    lock = RedisDistributedLock(redis_url, config=cfg, namespace=namespace)
    try:
        acquired = lock.acquire(key, owner, 5.0)
        q.put((owner, acquired))
    finally:
        lock.close()


def _mp_crash_holder(redis_url: str, namespace: str, session_id: str, old_digest: str) -> None:
    cfg = AuthConfig(
        issuer="https://auth.example.test",
        client_id="mp-client",
        client_secret=SecretValue("mp-secret-0123456789abcdef0123456789"),
        storage_encryption_key=_TEST_STORAGE_KEY,
    )
    store = RedisSessionStore(
        redis_url,
        config=cfg,
        encryption_key=_TEST_STORAGE_KEY,
        namespace=namespace,
    )
    store.begin_rotation(
        session_id,
        owner="crashed-worker",
        old_refresh_digest=old_digest,
        lease_ttl_seconds=0.3,
    )
    # Simulate abrupt process exit without releasing or completing rotation
    os._exit(1)


from typing import Any


@pytest.mark.integration
def test_r21_to_r25_multiprocess_redis_locks_fencing_and_crash() -> None:
    if not REAL_REDIS_URL:
        pytest.skip("LYBKOV_TEST_REDIS_URL not set")

    ns = f"mp-{uuid4().hex[:8]}"
    cfg = AuthConfig(
        issuer="https://auth.example.test",
        client_id="mp-client",
        client_secret=SecretValue("mp-secret-0123456789abcdef0123456789"),
        storage_encryption_key=_TEST_STORAGE_KEY,
    )
    store = RedisSessionStore(
        REAL_REDIS_URL,
        config=cfg,
        encryption_key=_TEST_STORAGE_KEY,
        namespace=ns,
    )
    lock = RedisDistributedLock(REAL_REDIS_URL, config=cfg, namespace=ns)

    try:
        # 1. Multiprocess lock exclusivity & R24 foreign release protection
        ctx = multiprocessing.get_context("spawn")
        q: multiprocessing.Queue[Any] = ctx.Queue()
        assert lock.acquire("reg:app", "parent-owner", 5.0) is True
        p = ctx.Process(
            target=_mp_lock_worker,
            args=(REAL_REDIS_URL, ns, "reg:app", "child-owner", q),
        )
        p.start()
        p.join(timeout=10)
        assert p.exitcode == 0
        owner, acq = q.get(timeout=2)
        assert owner == "child-owner" and acq is False

        # Foreign owner cannot release
        assert lock.release("reg:app", "wrong-owner") is False
        assert lock.release("reg:app", "parent-owner") is True

        # 2. R21 & R23: Process crashes while holding lease -> expires -> takeover succeeds
        now = utcnow()
        sess = LocalSession(
            id=f"sess-{uuid4().hex[:8]}",
            csrf_token="csrf-1",
            user=UserContext(
                subject="550e8400-e29b-41d4-a716-446655440000",
                session_id="sid-1",
                session_expires_at=now + timedelta(minutes=10),
            ),
            tokens=OAuthTokens(
                access_token="at-1",
                token_type="Bearer",
                expires_in=300,
                refresh_token="rt-1",
            ),
            created_at=now,
            expires_at=now + timedelta(minutes=10),
        )
        store.create(sess)
        old_digest = refresh_token_digest("rt-1")

        crash_proc = ctx.Process(
            target=_mp_crash_holder,
            args=(REAL_REDIS_URL, ns, sess.id, old_digest),
        )
        crash_proc.start()
        crash_proc.join(timeout=10)
        assert crash_proc.exitcode == 1

        # Immediately after crash, lease is still active -> busy
        claim1 = store.begin_rotation(
            sess.id, owner="survivor", old_refresh_digest=old_digest, lease_ttl_seconds=5.0
        )
        assert claim1.status == "in_progress"

        # Wait for 0.3s lease expiry -> survivor takes over cleanly
        time.sleep(0.4)
        claim2 = store.begin_rotation(
            sess.id, owner="survivor", old_refresh_digest=old_digest, lease_ttl_seconds=5.0
        )
        assert claim2.status == "acquired"

        # R25: Stale owner ("crashed-worker") cannot complete rotation or overwrite stale version
        stale_updated = LocalSession(
            id=sess.id,
            csrf_token=sess.csrf_token,
            user=sess.user,
            tokens=OAuthTokens(
                access_token="at-stale",
                token_type="Bearer",
                expires_in=300,
                refresh_token="rt-stale",
            ),
            created_at=sess.created_at,
            expires_at=sess.expires_at,
            version=2,
        )
        assert (
            store.complete_rotation(
                sess.id,
                owner="crashed-worker",
                old_refresh_digest=old_digest,
                updated=stale_updated,
            )
            is False
        )

        # Survivor completes rotation
        good_updated = LocalSession(
            id=sess.id,
            csrf_token=sess.csrf_token,
            user=sess.user,
            tokens=OAuthTokens(
                access_token="at-2",
                token_type="Bearer",
                expires_in=300,
                refresh_token="rt-2",
            ),
            created_at=sess.created_at,
            expires_at=sess.expires_at,
            version=2,
        )
        assert (
            store.complete_rotation(
                sess.id, owner="survivor", old_refresh_digest=old_digest, updated=good_updated
            )
            is True
        )

        # Stale version replace rejected
        assert store.replace(stale_updated, expected_version=1) is False

        # 3. Redis unavailability fails closed with RedisUnavailableError
        bad_store = RedisSessionStore(
            "redis://127.0.0.1:19999/0",
            config=cfg,
            encryption_key=_TEST_STORAGE_KEY,
            socket_timeout=0.3,
        )
        with pytest.raises(RedisUnavailableError):
            bad_store.get("any")
        bad_store.close()
    finally:
        store.close()
        lock.close()
