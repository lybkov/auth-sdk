from __future__ import annotations

import inspect
import json
import os
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from lybkov_auth import LocalSession, OAuthTokens, UserContext
from lybkov_auth.exceptions import StateError
from lybkov_auth.storage.interfaces import refresh_token_digest
from lybkov_auth.storage.redis import AsyncRedisSessionStore, RedisSessionStore


async def call(method, *args, **kwargs):
    result = method(*args, **kwargs)
    return await result if inspect.isawaitable(result) else result


def session(subject="user", sid="central"):
    now = datetime.now(UTC)
    return LocalSession(
        id=uuid4().hex,
        csrf_token="test-csrf",
        user=UserContext(issuer="https://auth.example.test", subject=subject, session_id=sid),
        tokens=OAuthTokens(
            access_token="test-access",
            token_type="Bearer",
            expires_in=300,
            refresh_token="test-refresh",
            obtained_at=now,
        ),
        created_at=now,
        expires_at=now + timedelta(hours=1),
        version=1,
    )


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.asyncio
async def test_delete_is_atomic_and_preserves_other_sessions(asynchronous):
    cls = AsyncRedisSessionStore if asynchronous else RedisSessionStore
    store = cls(os.environ["TEST_REDIS_URL"], namespace=uuid4().hex, encryption_key=b"k" * 32)
    first, second, unrelated = session(), session(), session("other", "other-central")
    try:
        for item in (first, second, unrelated):
            await call(store.create, item)
        await call(store._client.execute, "SET", store._keys.rot(first.id), "test-rotation")
        ttl = await call(store._client.execute, "PTTL", store._keys.sess(second.id))
        await call(store.delete, first.id)
        assert await call(store.get, first.id) is None
        assert await call(store._client.execute, "EXISTS", store._keys.rot(first.id)) == 0
        for key in (store._keys.sub("user"), store._keys.sid("central")):
            assert await call(store._client.execute, "SCARD", key) == 1
            assert await call(store._client.execute, "SISMEMBER", key, second.id) == 1
        assert await call(store.get, unrelated.id) == unrelated
        assert 0 < await call(store._client.execute, "PTTL", store._keys.sess(second.id)) <= ttl
        await call(store.delete, first.id)
        await call(store.delete, second.id)
        for key in (store._keys.sub("user"), store._keys.sid("central")):
            assert await call(store._client.execute, "EXISTS", key) == 0
        assert await call(store.get, unrelated.id) == unrelated
    finally:
        await call(store.delete, unrelated.id)
        await call(store.aclose if asynchronous else store.close)


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.asyncio
async def test_invalid_index_does_not_partially_delete_session(asynchronous):
    cls = AsyncRedisSessionStore if asynchronous else RedisSessionStore
    store = cls(os.environ["TEST_REDIS_URL"], namespace=uuid4().hex, encryption_key=b"k" * 32)
    item = session()
    try:
        await call(store.create, item)
        await call(store._client.execute, "SET", store._keys.sid("central"), "wrong-type")
        with pytest.raises(StateError, match="invalid type"):
            await call(store.delete, item.id)
        assert await call(store.get, item.id) == item
        assert await call(store._client.execute, "SISMEMBER", store._keys.sub("user"), item.id) == 1
    finally:
        await call(store._client.execute, "DEL", store._keys.sid("central"))
        await call(store.delete, item.id)
        await call(store.aclose if asynchronous else store.close)


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.asyncio
async def test_delete_retries_concurrent_update(asynchronous, monkeypatch):
    cls = AsyncRedisSessionStore if asynchronous else RedisSessionStore
    store = cls(os.environ["TEST_REDIS_URL"], namespace=uuid4().hex, encryption_key=b"k" * 32)
    item = session()
    await call(store.create, item)
    original = store._client.execute
    changed = False

    def execute(*args):
        nonlocal changed
        if args[0] == "EVAL" and "local raw = redis.call('GET'" in args[1] and not changed:
            changed = True
            updated = replace(item, version=2)
            from lybkov_auth.storage.redis import _encrypt_session

            original(
                "SET",
                store._keys.sess(item.id),
                _encrypt_session(store._aead, updated),
                "PX",
                3600000,
            )
        return original(*args)

    async def execute_async(*args):
        nonlocal changed
        if args[0] == "EVAL" and "local raw = redis.call('GET'" in args[1] and not changed:
            changed = True
            from lybkov_auth.storage.redis import _encrypt_session

            await original(
                "SET",
                store._keys.sess(item.id),
                _encrypt_session(store._aead, replace(item, version=2)),
                "PX",
                3600000,
            )
        return await original(*args)

    monkeypatch.setattr(store._client, "execute", execute_async if asynchronous else execute)
    try:
        await call(store.delete, item.id)
        assert changed
        for key in (
            store._keys.sess(item.id),
            store._keys.rot(item.id),
            store._keys.sub("user"),
            store._keys.sid("central"),
        ):
            assert await call(original, "EXISTS", key) == 0
    finally:
        await call(store.aclose if asynchronous else store.close)


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.asyncio
async def test_missing_session_cleans_only_its_stale_references(asynchronous):
    cls = AsyncRedisSessionStore if asynchronous else RedisSessionStore
    store = cls(
        os.environ["TEST_REDIS_URL"], namespace=f"test[*]?{uuid4().hex}", encryption_key=b"k" * 32
    )
    first, second = session(), session(sid="second-central")
    try:
        await call(store.create, first)
        await call(store.create, second)
        await call(store._client.execute, "DEL", store._keys.sess(first.id))
        await call(store._client.execute, "SET", store._keys.rot(first.id), "stale")
        await call(store.delete, first.id)
        assert await call(store._client.execute, "EXISTS", store._keys.sid("central")) == 0
        assert await call(store._client.execute, "EXISTS", store._keys.rot(first.id)) == 0
        assert await call(store._client.execute, "SCARD", store._keys.sub("user")) == 1
        assert await call(store.get, second.id) == second
        await call(store.delete, first.id)
        assert await call(store.get, second.id) == second
    finally:
        await call(store.delete, second.id)
        await call(store.aclose if asynchronous else store.close)


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.asyncio
async def test_rotation_after_31_seconds_fences_crashed_owner(asynchronous):
    cls = AsyncRedisSessionStore if asynchronous else RedisSessionStore
    store = cls(os.environ["TEST_REDIS_URL"], namespace=uuid4().hex, encryption_key=b"k" * 32)
    item = session()
    digest = refresh_token_digest(item.tokens.refresh_token)
    try:
        await call(store.create, item)
        args = dict(
            old_refresh_digest=digest,
            lease_ttl_seconds=30,
            source_generation=1,
            protocol_version="1.0",
        )
        first = await call(
            store.begin_rotation,
            item.id,
            owner="crashed",
            operation_id="original-operation",
            **args,
        )
        assert first.status == "acquired"
        record = json.loads(await call(store._client.execute, "GET", store._keys.rot(item.id)))
        record["started_at"] -= 31000
        record["lease_expires_at"] -= 31000
        await call(
            store._client.execute, "SET", store._keys.rot(item.id), json.dumps(record), "KEEPTTL"
        )
        updated = replace(
            item,
            version=2,
            token_generation=2,
            tokens=replace(item.tokens, refresh_token="test-rotated"),
        )
        assert not await call(
            store.complete_rotation,
            item.id,
            owner="crashed",
            old_refresh_digest=digest,
            updated=updated,
        )
        assert await call(store.get, item.id) == item
        recovered = await call(
            store.begin_rotation, item.id, owner="recovery", operation_id="unused-candidate", **args
        )
        assert recovered.status == "acquired"
        assert recovered.record.operation_id == "original-operation"
        assert not await call(
            store.complete_rotation,
            item.id,
            owner="crashed",
            old_refresh_digest=digest,
            updated=updated,
        )
        assert await call(
            store.complete_rotation,
            item.id,
            owner="recovery",
            old_refresh_digest=digest,
            updated=updated,
        )
        assert await call(store.get, item.id) == updated
    finally:
        await call(store.delete, item.id)
        await call(store.aclose if asynchronous else store.close)
