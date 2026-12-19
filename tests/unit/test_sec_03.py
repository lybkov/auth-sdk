"""Regression coverage for SEC-03 SDK hardening."""

import json
from datetime import timedelta
from pathlib import Path

import httpx
import pytest

from lybkov_auth import AsyncAuthClient, AuthClient, LocalSession, OAuthTokens, UserContext
from lybkov_auth.adapters._bff import browser_authorization, require_browser_authorization
from lybkov_auth.discovery import validate_discovery
from lybkov_auth.exceptions import (
    ConfigurationError,
    ResponseValidationError,
    StateError,
    StorageError,
)
from lybkov_auth.models.common import utcnow
from lybkov_auth.models.registration import RegistrationState
from lybkov_auth.storage import FileCredentialsStore, FileSessionStore
from lybkov_auth.storage.crypto import StorageCipher
from tests.unit.conftest import TEST_ISSUER, discovery_payload, make_config


def test_avatar_rejects_untrusted_origin() -> None:
    def unexpected_request(request: httpx.Request) -> httpx.Response:
        pytest.fail("The avatar request must be rejected before reaching the transport")

    with AuthClient(make_config(), transport=httpx.MockTransport(unexpected_request)) as auth:
        with pytest.raises(ResponseValidationError, match="issuer origin"):
            auth.profile.get_avatar("test-token", picture_url="https://images.example.test/avatar")


@pytest.mark.asyncio
async def test_async_avatar_rejects_untrusted_origin() -> None:
    def unexpected_request(request: httpx.Request) -> httpx.Response:
        pytest.fail("The avatar request must be rejected before reaching the transport")

    async with AsyncAuthClient(
        make_config(), transport=httpx.MockTransport(unexpected_request)
    ) as auth:
        with pytest.raises(ResponseValidationError, match="issuer origin"):
            await auth.profile.get_avatar(
                "test-token", picture_url="https://images.example.test/avatar"
            )


def test_discovery_rejects_untrusted_token_endpoint() -> None:
    document = discovery_payload(token_endpoint="https://other.example.test/oauth/token")
    with pytest.raises(ResponseValidationError, match="issuer origin"):
        validate_discovery(document, make_config())


def test_merge_keeps_validated_empty_authorization() -> None:
    current = UserContext(subject="user", issuer=TEST_ISSUER)
    stored = UserContext(
        subject="user",
        issuer=TEST_ISSUER,
        name="Display name",
        scopes=("profile",),
        permissions=("items.read",),
        roles=("owner",),
        role="owner",
    )
    merged = current.with_profile(stored)
    assert merged.name == stored.name
    assert merged.scopes == merged.permissions == merged.roles == ()
    assert not merged.has_role("owner")


def test_merge_requires_matching_identity() -> None:
    current = UserContext(subject="user", issuer=TEST_ISSUER)
    for profile in (
        UserContext(subject="other", issuer=TEST_ISSUER),
        UserContext(subject="user", issuer="https://other.example.test"),
        UserContext(subject="user"),
    ):
        with pytest.raises(ValueError, match="identity"):
            current.with_profile(profile)


def test_userinfo_limits_additional_claims() -> None:
    user = UserContext.from_userinfo(
        {"sub": "user", "username": "display", "unrequested_claim": "private"}
    )
    assert user.claims == {"username": "display"}


def test_avatar_rejects_svg() -> None:
    def response(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"<svg/>", headers={"Content-Type": "image/svg+xml"})

    with AuthClient(make_config(), transport=httpx.MockTransport(response)) as auth:
        with pytest.raises(ResponseValidationError, match="Content-Type"):
            auth.profile.get_avatar("test-token", picture_url=f"{TEST_ISSUER}/avatar")


def test_browser_authorization_requires_matching_cookie() -> None:
    config = make_config(cookie_secure=True)
    state, cookie = browser_authorization(config)
    _, unrelated = browser_authorization(config)
    assert cookie.name.startswith("__Host-")
    assert cookie.secure and cookie.httponly
    assert cookie.domain is None and cookie.path == "/" and cookie.samesite == "lax"
    with pytest.raises(StateError):
        require_browser_authorization(config, state, {})
    with pytest.raises(StateError):
        require_browser_authorization(config, state, {cookie.name: unrelated.value})
    assert require_browser_authorization(config, state, {cookie.name: cookie.value}) == cookie.name


def test_configured_storage_cipher_requires_authenticated_ciphertext() -> None:
    cipher = StorageCipher(b"k" * 32)
    record = cipher.encrypt_text("synthetic session", aad="session-1")
    assert cipher.decrypt_text(record, aad="session-1") == "synthetic session"
    for payload, context in (
        ("synthetic session", "session-1"),
        ("enc:v1:!!!", "session-1"),
        (record, "session-2"),
    ):
        with pytest.raises(StorageError):
            cipher.decrypt_text(payload, aad=context)


def test_file_credentials_require_key_and_keep_records_scoped(tmp_path: Path) -> None:
    path = tmp_path / "credentials.json"
    with pytest.raises(ConfigurationError, match="32-byte key"):
        FileCredentialsStore(path)
    with pytest.raises(ConfigurationError, match="32-byte key"):
        FileCredentialsStore(path, encryption_key=b"short")
    key = b"f" * 32
    first = FileCredentialsStore(path, encryption_key=key, namespace="first")
    first.save(RegistrationState(app_id="synthetic-app", client_id="synthetic-client"))
    assert "synthetic-client" not in path.read_text()
    stored = first.load()
    assert stored is not None and stored.client_id == "synthetic-client"
    second = FileCredentialsStore(path, encryption_key=key, namespace="second")
    with pytest.raises(StorageError):
        second.load()


@pytest.mark.parametrize("legacy_encrypted", [False, True])
def test_file_session_legacy_migration(tmp_path: Path, legacy_encrypted: bool) -> None:
    path = tmp_path / "sessions.json"
    now = utcnow()
    session = LocalSession(
        id="session-1",
        csrf_token="synthetic-csrf",
        user=UserContext(subject="user", issuer=TEST_ISSUER),
        tokens=OAuthTokens(access_token="synthetic-access", token_type="Bearer", expires_in=600),
        created_at=now,
        expires_at=now + timedelta(minutes=10),
    )
    old_key = b"o" * 32 if legacy_encrypted else None
    payload = session.to_dict()
    record = (
        {"enc": StorageCipher(old_key).encrypt_text(json.dumps(payload), aad=session.id)}
        if legacy_encrypted
        else payload
    )
    path.write_text(json.dumps({"sessions": {session.id: record}, "rotations": {}}))
    store = FileSessionStore(path, encryption_key=b"n" * 32)
    with pytest.raises(StorageError):
        store.get(session.id)
    assert store.migrate_legacy(legacy_encryption_key=old_key)
    assert not store.migrate_legacy(legacy_encryption_key=old_key)
    assert store.get(session.id) == session
    assert "synthetic-access" not in path.read_text()
