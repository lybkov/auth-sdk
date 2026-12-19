"""Independent Redis storage keys; these checks require no network access."""

import base64

import pytest

from lybkov_auth.config import SecretValue
from lybkov_auth.exceptions import ConfigurationError
from lybkov_auth.storage import AsyncRedisSessionStore, RedisSessionStore
from lybkov_auth.storage.crypto import generate_storage_key, require_storage_key
from lybkov_auth.storage.redis import derive_aead
from tests.unit.conftest import make_config


@pytest.mark.parametrize("store_type", [RedisSessionStore, AsyncRedisSessionStore])
@pytest.mark.parametrize(
    "key", [None, b"", b"short", b"x" * 31, b"x" * 33, SecretValue("invalid-base64")]
)
def test_redis_requires_independent_valid_key(store_type, key) -> None:
    with pytest.raises(ConfigurationError):
        store_type("redis://127.0.0.1:1/0", config=make_config(), encryption_key=key)


@pytest.mark.parametrize("store_type", [RedisSessionStore, AsyncRedisSessionStore])
def test_valid_key_accepts_raw_and_secret_configuration(store_type) -> None:
    key = generate_storage_key()
    raw = require_storage_key(key)
    store_type("redis://127.0.0.1:1/0", namespace="test", encryption_key=raw)
    store_type("redis://127.0.0.1:1/0", namespace="test", encryption_key=key)


def test_oauth_secret_rotation_does_not_change_storage_key() -> None:
    key = generate_storage_key()
    first = derive_aead(make_config(client_secret=SecretValue("first-oauth-secret")), key)
    second = derive_aead(make_config(client_secret=SecretValue("second-oauth-secret")), key)
    nonce = b"n" * 12
    record = first.encrypt(nonce, b"synthetic-private-data", b"test-context")
    assert second.decrypt(nonce, record, b"test-context") == b"synthetic-private-data"


def test_key_generation_and_redaction() -> None:
    first, second = generate_storage_key(), generate_storage_key()
    raw = require_storage_key(first)
    assert len(raw) == 32
    assert raw != require_storage_key(second)
    encoded = base64.b64encode(raw).decode("ascii")
    assert encoded not in repr(first)
    assert encoded not in str(first)
