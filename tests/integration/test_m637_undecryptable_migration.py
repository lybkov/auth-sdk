"""M6.3.7 undecryptable vs expired migrate_redis_sessions — real Redis, no client mocks."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta

import pytest

from lybkov_auth import (
    AuthConfig,
    LocalSession,
    OAuthTokens,
    SecretValue,
    UserContext,
    user_menu_dict,
)
from lybkov_auth.storage import SyncRedisClient
from lybkov_auth.storage.migration import (
    _mig_done_key,
    _mig_lock_key,
    migrate_redis_sessions,
)
from lybkov_auth.storage.redis import RedisSessionStore, _encrypt_session, derive_aead

pytestmark = pytest.mark.skipif(not os.environ.get("REDIS_URL"), reason="REDIS_URL required")

SRC_PREFIX = "auth_sdk:v1"
DST_PREFIX = "lybkov_auth:v1"


def _cfg() -> AuthConfig:
    return AuthConfig(
        issuer="https://auth.lybkov.ru",
        client_id="sdk-m637-client",
        client_secret=SecretValue("secret"),
        redirect_uri="https://app.example.test/auth/callback",
        access_mode="owner_only",
    )


def _session(session_id: str, *, expired: bool = False) -> LocalSession:
    now = datetime.now(UTC)
    exp = now - timedelta(days=1) if expired else now + timedelta(days=7)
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
            name="Andrey",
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


def _clean(client: SyncRedisClient, namespace: str, ids: list[str]) -> None:
    keys = [
        _mig_done_key(DST_PREFIX, namespace),
        _mig_lock_key(DST_PREFIX, namespace),
    ]
    for sid in ids:
        keys.append(f"{SRC_PREFIX}:{namespace}:sess:{sid}")
        keys.append(f"{DST_PREFIX}:{namespace}:sess:{sid}")
    client.execute("DEL", *keys)


def test_undecryptable_preserved_expired_deleted() -> None:
    redis_url = os.environ["REDIS_URL"]
    cfg = _cfg()
    key = os.urandom(32)
    namespace = "m637-undec"
    client = SyncRedisClient(redis_url)
    ids = ["ok-1", "bad-1", "exp-1"]
    try:
        _clean(client, namespace, ids)
        store = RedisSessionStore(
            redis_url, config=cfg, encryption_key=key, namespace=namespace, key_prefix=SRC_PREFIX
        )
        try:
            store.create(_session("ok-1"))
        finally:
            store.close()

        aead = derive_aead(cfg, key)
        exp_sess = _session("exp-1", expired=True)
        exp_doc = _encrypt_session(aead, exp_sess)
        client.execute(
            "SET",
            f"{SRC_PREFIX}:{namespace}:sess:exp-1",
            exp_doc,
            "EX",
            3600,
        )

        bad_key = f"{SRC_PREFIX}:{namespace}:sess:bad-1"
        client.execute(
            "SET",
            bad_key,
            '{"v":1,"d":null,"n":"AAAA","c":"not-valid-ciphertext"}',
            "EX",
            3600,
        )

        res = migrate_redis_sessions(
            redis_url,
            source_config=cfg,
            target_config=cfg,
            source_prefix=SRC_PREFIX,
            target_prefix=DST_PREFIX,
            source_namespace=namespace,
            target_namespace=namespace,
            encryption_key=key,
        )
        assert res.migrated_sessions == 1
        assert res.undecryptable_sessions == 1
        assert res.already_done is False
        assert client.execute("EXISTS", bad_key) == 1
        assert client.execute("EXISTS", f"{SRC_PREFIX}:{namespace}:sess:exp-1") == 0
        assert client.execute("EXISTS", f"{SRC_PREFIX}:{namespace}:sess:ok-1") == 0
        assert client.execute("EXISTS", _mig_done_key(DST_PREFIX, namespace)) != 1

        target = RedisSessionStore(
            redis_url, config=cfg, encryption_key=key, namespace=namespace, key_prefix=DST_PREFIX
        )
        try:
            assert target.get("ok-1") is not None
            assert target.get("bad-1") is None
            assert target.get("exp-1") is None
        finally:
            target.close()

        again = migrate_redis_sessions(
            redis_url,
            source_config=cfg,
            target_config=cfg,
            source_prefix=SRC_PREFIX,
            target_prefix=DST_PREFIX,
            source_namespace=namespace,
            target_namespace=namespace,
            encryption_key=key,
        )
        assert again.migrated_sessions == 0
        assert again.undecryptable_sessions == 1
        assert again.already_done is False
        assert client.execute("EXISTS", bad_key) == 1
    finally:
        _clean(client, namespace, ids)
        client.close()


def test_decode_session_adapter() -> None:
    redis_url = os.environ["REDIS_URL"]
    cfg = _cfg()
    key = os.urandom(32)
    namespace = "m637-adapter"
    client = SyncRedisClient(redis_url)
    sid = "adapted-1"
    try:
        _clean(client, namespace, [sid])
        raw_key = f"{SRC_PREFIX}:{namespace}:sess:{sid}"
        client.execute("SET", raw_key, '{"custom":true}', "EX", 3600)

        def decode(redis_key: str, session_id: str, doc: str) -> LocalSession | None:
            if "custom" not in doc:
                return None
            return _session(session_id)

        res = migrate_redis_sessions(
            redis_url,
            source_config=cfg,
            target_config=cfg,
            source_prefix=SRC_PREFIX,
            target_prefix=DST_PREFIX,
            source_namespace=namespace,
            target_namespace=namespace,
            encryption_key=key,
            decode_session=decode,
        )
        assert res.migrated_sessions == 1
        assert client.execute("EXISTS", raw_key) == 0
    finally:
        _clean(client, namespace, [sid])
        client.close()


def test_user_menu_dict_contract() -> None:
    user = UserContext(
        subject="sub-1",
        issuer="https://auth.lybkov.ru",
        name="Андрей",
        role="owner",
        roles=("owner",),
        picture="https://auth.lybkov.ru/pic",
        profile_url="https://auth.lybkov.ru/portal/profile",
    )
    menu = user_menu_dict(user)
    assert menu["display_name"] == "Андрей"
    assert menu["role_label"] == "Владелец"
    assert menu["avatar_url"] == "https://auth.lybkov.ru/pic"
    assert menu["edit_profile_url"] == "https://auth.lybkov.ru/portal/profile"
