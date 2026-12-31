"""Tests for SVG avatar support, SVG sanitization, and profile fetch on session creation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest

from lybkov_auth.config import AuthConfig
from lybkov_auth.exceptions import AuthUnavailableError, ResponseValidationError
from lybkov_auth.models.tokens import OAuthTokens
from lybkov_auth.models.user import UserContext
from lybkov_auth.profile.client import _parse_picture_response
from lybkov_auth.sessions.manager import AsyncSessionManager, SessionManager
from lybkov_auth.storage.memory import AsyncInMemorySessionStore, InMemorySessionStore


def _make_response(
    content: bytes, content_type: str = "image/svg+xml", status: int = 200
) -> httpx.Response:
    return httpx.Response(status, content=content, headers={"Content-Type": content_type})


def test_parse_picture_response_accepts_safe_svg() -> None:
    svg = (
        b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">'
        b'<circle cx="50" cy="50" r="40" fill="#34D399"/></svg>'
    )
    pic = _parse_picture_response(_make_response(svg, "image/svg+xml; charset=utf-8"))
    assert pic.content_type == "image/svg+xml"
    assert pic.content == svg


@pytest.mark.parametrize(
    "bad_svg",
    [
        b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
        b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><circle r="10"/></svg>',
        b'<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><div>x</div></foreignObject></svg>',
        b'<svg xmlns="http://www.w3.org/2000/svg"><a href="https://evil.example/x"/></svg>',
        b'<svg xmlns="http://www.w3.org/2000/svg"><a href="javascript:alert(1)"/></svg>',
        b'<svg xmlns="http://www.w3.org/2000/svg"><rect style="fill:url(https://evil.example/a)"/></svg>',
        b'<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg>&xxe;</svg>',
    ],
)
def test_parse_picture_response_rejects_unsafe_svg(bad_svg: bytes) -> None:
    with pytest.raises(ResponseValidationError):
        _parse_picture_response(_make_response(bad_svg))


class _FakeValidator:
    def require(self, token: str) -> None:
        raise AssertionError("not expected when user provided")


class _FakeAsyncValidator:
    async def require(self, token: str) -> None:
        raise AssertionError("not expected when user provided")


class _FakeOAuth:
    pass


class _FakeProfile:
    def __init__(self, picture: str | None = None, fail: bool = False) -> None:
        self.picture = picture
        self.fail = fail
        self.calls = 0

    def get_profile(self, access_token: str) -> UserContext:
        self.calls += 1
        if self.fail:
            raise AuthUnavailableError("Auth temporarily unavailable")
        return UserContext(
            issuer="https://auth.lybkov.ru",
            subject="user-1",
            name="Test User",
            picture=self.picture,
            profile_version=3,
        )


class _FakeAsyncProfile(_FakeProfile):
    async def get_profile(self, access_token: str) -> UserContext:  # type: ignore[override]
        return super().get_profile(access_token)


def test_create_session_fetches_profile_picture_and_survives_outage() -> None:
    cfg = AuthConfig(
        issuer="https://auth.lybkov.ru",
        client_id="app-1",
        client_type="public",
        redirect_uri="https://app.lybkov.ru/auth/callback",
    )
    tokens = OAuthTokens(
        access_token="tok-1", token_type="Bearer", expires_in=3600, scopes=("openid", "profile")
    )
    base_user = UserContext(
        issuer="https://auth.lybkov.ru",
        subject="user-1",
        name="Test",
        session_expires_at=datetime.now(UTC) + timedelta(hours=1),
    )

    pic_url = "https://auth.lybkov.ru/oauth/userinfo/picture/user-1/3?client_id=app-1"
    profile = _FakeProfile(picture=pic_url)
    mgr = SessionManager(
        cfg,
        InMemorySessionStore(),
        _FakeValidator(),  # type: ignore[arg-type]
        _FakeOAuth(),  # type: ignore[arg-type]
        profile=profile,  # type: ignore[arg-type]
    )
    sess = mgr.create_session(tokens, base_user)
    assert sess.user.picture == pic_url
    assert profile.calls == 1

    updated = mgr.update_user(
        sess.id,
        UserContext(
            issuer="https://auth.lybkov.ru", subject="user-1", picture="https://auth.lybkov.ru/pic/4"
        ),
    )
    assert updated is not None
    assert mgr.get_session(sess.id).user.picture == "https://auth.lybkov.ru/pic/4"

    failing_profile = _FakeProfile(fail=True)
    mgr2 = SessionManager(
        cfg,
        InMemorySessionStore(),
        _FakeValidator(),  # type: ignore[arg-type]
        _FakeOAuth(),  # type: ignore[arg-type]
        profile=failing_profile,  # type: ignore[arg-type]
    )
    sess2 = mgr2.create_session(tokens, base_user)
    assert sess2.user.subject == "user-1"
    assert sess2.user.picture is None


@pytest.mark.asyncio
async def test_async_create_session_fetches_profile_and_updates_user() -> None:
    cfg = AuthConfig(
        issuer="https://auth.lybkov.ru",
        client_id="app-1",
        client_type="public",
        redirect_uri="https://app.lybkov.ru/auth/callback",
    )
    tokens = OAuthTokens(
        access_token="tok-1", token_type="Bearer", expires_in=3600, scopes=("openid", "profile")
    )
    base_user = UserContext(
        issuer="https://auth.lybkov.ru",
        subject="user-1",
        name="Test",
        session_expires_at=datetime.now(UTC) + timedelta(hours=1),
    )

    pic_url = "https://auth.lybkov.ru/oauth/userinfo/picture/user-1/3?client_id=app-1"
    profile = _FakeAsyncProfile(picture=pic_url)
    mgr = AsyncSessionManager(
        cfg,
        AsyncInMemorySessionStore(),
        _FakeAsyncValidator(),  # type: ignore[arg-type]
        _FakeOAuth(),  # type: ignore[arg-type]
        profile=profile,  # type: ignore[arg-type]
    )
    sess = await mgr.create_session(tokens, base_user)
    assert sess.user.picture == pic_url

    updated = await mgr.update_user(
        sess.id,
        UserContext(
            issuer="https://auth.lybkov.ru", subject="user-1", picture="https://auth.lybkov.ru/pic/5"
        ),
    )
    assert updated is not None
    assert (await mgr.get_session(sess.id)).user.picture == "https://auth.lybkov.ru/pic/5"
