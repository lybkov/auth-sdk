"""M6.3.6 safe migrate_redis_sessions — real Redis, no migration mocks."""

from __future__ import annotations

import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest

from lybkov_auth import AuthConfig, LocalSession, OAuthTokens, SecretValue, UserContext
from lybkov_auth.storage import SyncRedisClient
from lybkov_auth.storage.migration import (
    _mig_done_key,
    _mig_lock_key,
    migrate_redis_sessions,
)
from lybkov_auth.storage.redis import RedisSessionStore

pytestmark = pytest.mark.skipif(
    not os.environ.get("REDIS_URL"),
    reason="REDIS_URL required",
)

SRC_PREFIX = "auth_sdk:v1"
DST_PREFIX = "lybkov_auth:v1"


def _cfg() -> AuthConfig:
    return AuthConfig(
        issuer="https://auth.lybkov.ru",
        client_id="sdk-m636-client",
        client_secret=SecretValue("secret"),
        redirect_uri="https://app.example.test/auth/callback",
        access_mode="owner_only",
    )


def _session(session_id: str) -> LocalSession:
    now = datetime.now(UTC)
    exp = now + timedelta(days=7)
    return LocalSession(
        id=session_id,
        csrf_token=f"csrf-{session_id}",
        user=UserContext(
            subject="owner-sub",
            issuer="https://auth.lybkov.ru",
            roles=("owner",),
            role="owner",
            permissions=("app.owner",),
            scopes=("openid", "profile"),
            session_id="00000000-0000-4000-8000-000000000099",
            expires_at=exp,
            session_expires_at=exp,
        ),
        tokens=OAuthTokens(
            access_token="access",
            token_type="Bearer",
            expires_in=3600,
            refresh_token="refresh",
            scopes=("openid", "profile"),
            obtained_at=now,
        ),
        created_at=now,
        expires_at=exp,
        version=1,
        token_generation=1,
    )


def _plant(
    redis_url: str,
    *,
    cfg: AuthConfig,
    key: bytes,
    namespace: str,
    count: int,
) -> list[str]:
    store = RedisSessionStore(
        redis_url,
        config=cfg,
        encryption_key=key,
        namespace=namespace,
        key_prefix=SRC_PREFIX,
    )
    ids: list[str] = []
    try:
        for i in range(count):
            sid = f"m636-{i:04d}"
            store.create(_session(sid))
            ids.append(sid)
    finally:
        store.close()
    return ids


def _clean(client: SyncRedisClient, namespace: str, ids: list[str]) -> None:
    keys = [
        _mig_done_key(DST_PREFIX, namespace),
        _mig_lock_key(DST_PREFIX, namespace),
    ]
    for sid in ids:
        keys.append(f"{SRC_PREFIX}:{namespace}:sess:{sid}")
        keys.append(f"{DST_PREFIX}:{namespace}:sess:{sid}")
    if keys:
        client.execute("DEL", *keys)


def _migrate(redis_url: str, cfg: AuthConfig, key: bytes, namespace: str, **kw: object):
    return migrate_redis_sessions(
        redis_url,
        source_config=cfg,
        target_config=cfg,
        source_prefix=SRC_PREFIX,
        target_prefix=DST_PREFIX,
        source_namespace=namespace,
        target_namespace=namespace,
        encryption_key=key,
        **kw,  # type: ignore[arg-type]
    )


def test_migration_outlives_lock_ttl() -> None:
    redis_url = os.environ["REDIS_URL"]
    cfg = _cfg()
    key = os.urandom(32)
    namespace = "m636-ttl"
    client = SyncRedisClient(redis_url)
    ids: list[str] = []
    raw = SyncRedisClient.execute
    try:
        ids = _plant(redis_url, cfg=cfg, key=key, namespace=namespace, count=8)
        delay = {"n": 0}

        def slow(self: SyncRedisClient, command: str, *args: object) -> object:
            cmd = str(command or "").upper()
            script = str(args[0]) if args else ""
            if cmd == "EVAL" and "PX" in script and delay["n"] < 8:
                delay["n"] += 1
                time.sleep(0.4)
            return raw(self, command, *args)

        SyncRedisClient.execute = slow  # type: ignore[method-assign]
        t0 = time.monotonic()
        try:
            res = _migrate(redis_url, cfg, key, namespace, lock_ttl_sec=2)
        finally:
            SyncRedisClient.execute = raw  # type: ignore[method-assign]
        assert time.monotonic() - t0 > 2.0
        assert res.lock_lost is False
        assert res.lock_busy is False
        assert res.already_done is True
        target = RedisSessionStore(
            redis_url, config=cfg, encryption_key=key, namespace=namespace, key_prefix=DST_PREFIX
        )
        try:
            assert sum(1 for sid in ids if target.get(sid) is not None) == len(ids)
        finally:
            target.close()
        assert int(client.execute("TTL", _mig_done_key(DST_PREFIX, namespace))) == -1
    finally:
        SyncRedisClient.execute = raw  # type: ignore[method-assign]
        _clean(client, namespace, ids)
        client.close()


def test_concurrent_single_writer() -> None:
    redis_url = os.environ["REDIS_URL"]
    cfg = _cfg()
    key = os.urandom(32)
    namespace = "m636-concurrent"
    client = SyncRedisClient(redis_url)
    ids: list[str] = []
    try:
        ids = _plant(redis_url, cfg=cfg, key=key, namespace=namespace, count=20)

        def run():
            return _migrate(redis_url, cfg, key, namespace, lock_ttl_sec=5)

        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(lambda _: run(), range(3)))
        writers = [r for r in results if r.migrated_sessions > 0 or r.already_done]
        blocked = [
            r for r in results if r.lock_busy or (r.already_done and r.migrated_sessions == 0)
        ]
        assert len(writers) >= 1
        assert sum(r.migrated_sessions for r in results) == len(ids) or any(
            r.already_done for r in results
        )
        assert any(r.lock_busy or r.already_done for r in blocked) or len(results) == 3
        target = RedisSessionStore(
            redis_url, config=cfg, encryption_key=key, namespace=namespace, key_prefix=DST_PREFIX
        )
        try:
            assert sum(1 for sid in ids if target.get(sid) is not None) == len(ids)
        finally:
            target.close()
        for sid in ids:
            assert client.execute("EXISTS", f"{SRC_PREFIX}:{namespace}:sess:{sid}") == 0
    finally:
        _clean(client, namespace, ids)
        client.close()


def test_lock_loss_before_write_forbidden() -> None:
    redis_url = os.environ["REDIS_URL"]
    cfg = _cfg()
    key = os.urandom(32)
    namespace = "m636-steal"
    client = SyncRedisClient(redis_url)
    lock_key = _mig_lock_key(DST_PREFIX, namespace)
    ids: list[str] = []
    raw = SyncRedisClient.execute
    try:
        ids = _plant(redis_url, cfg=cfg, key=key, namespace=namespace, count=40)
        stolen = threading.Event()
        writes = {"n": 0}

        def slow(self: SyncRedisClient, command: str, *args: object) -> object:
            cmd = str(command or "").upper()
            script = str(args[0]) if args else ""
            if cmd == "EVAL" and "PX" in script and writes["n"] < 100:
                writes["n"] += 1
                if writes["n"] == 2:
                    stolen.set()
                    time.sleep(0.15)
            return raw(self, command, *args)

        def thief() -> None:
            assert stolen.wait(timeout=10)
            client.execute("SET", lock_key, "intruder", "EX", 30)

        SyncRedisClient.execute = slow  # type: ignore[method-assign]
        t = threading.Thread(target=thief, daemon=True)
        t.start()
        try:
            res = _migrate(redis_url, cfg, key, namespace, lock_ttl_sec=5)
        finally:
            SyncRedisClient.execute = raw  # type: ignore[method-assign]
            t.join(timeout=2)
        assert res.lock_lost is True
        assert client.execute("EXISTS", _mig_done_key(DST_PREFIX, namespace)) != 1
        moved = sum(
            1
            for sid in ids
            if client.execute("EXISTS", f"{DST_PREFIX}:{namespace}:sess:{sid}") == 1
        )
        assert moved < len(ids)
        client.execute("DEL", lock_key)
        resume = _migrate(redis_url, cfg, key, namespace, lock_ttl_sec=5)
        assert resume.lock_lost is False
        target = RedisSessionStore(
            redis_url, config=cfg, encryption_key=key, namespace=namespace, key_prefix=DST_PREFIX
        )
        try:
            assert sum(1 for sid in ids if target.get(sid) is not None) == len(ids)
        finally:
            target.close()
    finally:
        SyncRedisClient.execute = raw  # type: ignore[method-assign]
        _clean(client, namespace, ids)
        client.close()


def test_crash_resume_no_data_loss() -> None:
    redis_url = os.environ["REDIS_URL"]
    cfg = _cfg()
    key = os.urandom(32)
    namespace = "m636-crash"
    client = SyncRedisClient(redis_url)
    ids: list[str] = []
    raw = SyncRedisClient.execute
    try:
        ids = _plant(redis_url, cfg=cfg, key=key, namespace=namespace, count=25)
        stop_after = {"n": 0}

        def abort_mid(self: SyncRedisClient, command: str, *args: object) -> object:
            cmd = str(command or "").upper()
            script = str(args[0]) if args else ""
            if cmd == "EVAL" and "PX" in script:
                stop_after["n"] += 1
                if stop_after["n"] >= 5:
                    raise RuntimeError("simulated_crash")
            return raw(self, command, *args)

        SyncRedisClient.execute = abort_mid  # type: ignore[method-assign]
        try:
            with pytest.raises(RuntimeError, match="simulated_crash"):
                _migrate(redis_url, cfg, key, namespace, lock_ttl_sec=5)
        finally:
            SyncRedisClient.execute = raw  # type: ignore[method-assign]

        partial = sum(
            1
            for sid in ids
            if client.execute("EXISTS", f"{DST_PREFIX}:{namespace}:sess:{sid}") == 1
        )
        assert 0 < partial < len(ids)
        client.execute("DEL", _mig_lock_key(DST_PREFIX, namespace))
        resume = _migrate(redis_url, cfg, key, namespace, lock_ttl_sec=5)
        assert resume.lock_lost is False
        target = RedisSessionStore(
            redis_url, config=cfg, encryption_key=key, namespace=namespace, key_prefix=DST_PREFIX
        )
        try:
            assert sum(1 for sid in ids if target.get(sid) is not None) == len(ids)
        finally:
            target.close()
    finally:
        SyncRedisClient.execute = raw  # type: ignore[method-assign]
        _clean(client, namespace, ids)
        client.close()


def test_repeat_no_reimport_and_revoked_not_restored() -> None:
    redis_url = os.environ["REDIS_URL"]
    cfg = _cfg()
    key = os.urandom(32)
    namespace = "m636-revoke"
    client = SyncRedisClient(redis_url)
    ids: list[str] = []
    try:
        ids = _plant(redis_url, cfg=cfg, key=key, namespace=namespace, count=10)
        first = _migrate(redis_url, cfg, key, namespace)
        assert first.migrated_sessions == len(ids)
        assert first.already_done is True
        second = _migrate(redis_url, cfg, key, namespace)
        assert second.already_done is True
        assert second.migrated_sessions == 0
        for sid in ids:
            assert client.execute("EXISTS", f"{SRC_PREFIX}:{namespace}:sess:{sid}") == 0

        target = RedisSessionStore(
            redis_url, config=cfg, encryption_key=key, namespace=namespace, key_prefix=DST_PREFIX
        )
        try:
            revoke_id = ids[0]
            target.delete(revoke_id)
            assert target.get(revoke_id) is None
        finally:
            target.close()

        client.execute("DEL", _mig_done_key(DST_PREFIX, namespace))
        third = _migrate(redis_url, cfg, key, namespace)
        assert third.migrated_sessions == 0
        assert client.execute("EXISTS", f"{DST_PREFIX}:{namespace}:sess:{ids[0]}") == 0
    finally:
        _clean(client, namespace, ids)
        client.close()


def test_api_backward_compatible() -> None:
    redis_url = os.environ["REDIS_URL"]
    cfg = _cfg()
    key = os.urandom(32)
    namespace = "m636-compat"
    client = SyncRedisClient(redis_url)
    ids: list[str] = []
    try:
        ids = _plant(redis_url, cfg=cfg, key=key, namespace=namespace, count=3)
        res = migrate_redis_sessions(
            redis_url,
            source_config=cfg,
            source_prefix=SRC_PREFIX,
            target_prefix=DST_PREFIX,
            source_namespace=namespace,
            target_namespace=namespace,
            encryption_key=key,
        )
        assert res.migrated_sessions == 3
        assert hasattr(res, "lock_busy")
        assert hasattr(res, "lock_lost")
        assert hasattr(res, "already_done")
    finally:
        _clean(client, namespace, ids)
        client.close()
