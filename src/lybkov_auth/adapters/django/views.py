"""Django BFF views for /auth/* routes."""

from __future__ import annotations

import json
from typing import Any

from django.http import HttpResponse, HttpResponseRedirect, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from ...exceptions import AuthenticationError, AuthError
from ...models.session import CookieSpec
from .._bff import (
    browser_authorization,
    error_payload,
    error_to_http_status,
    require_browser_authorization,
    safe_registration_status,
    user_profile_dict,
    validate_prompt,
    validate_return_url,
)
from .client import get_django_auth


def _apply_cookie(response: HttpResponse, spec: CookieSpec) -> None:
    response.set_cookie(
        key=spec.name,
        value=spec.value,
        max_age=spec.max_age,
        path=spec.path,
        domain=spec.domain,
        secure=spec.secure,
        httponly=spec.httponly,
        samesite=spec.samesite.capitalize() if spec.samesite != "none" else "None",
    )


def _clear_cookies(response: HttpResponse, auth: Any) -> None:
    response.delete_cookie(
        auth.config.cookie_name,
        path=auth.config.cookie_path,
        domain=auth.config.cookie_domain,
    )
    response.delete_cookie(
        auth.config.csrf_cookie_name,
        path=auth.config.cookie_path,
        domain=auth.config.cookie_domain,
    )


@require_GET
def login_view(request: Any) -> HttpResponse:
    auth = get_django_auth()
    safe_return_to = validate_return_url(request.GET.get("return_to"), auth.config)
    safe_prompt = validate_prompt(request.GET.get("prompt"))
    state, browser_cookie = browser_authorization(auth.config)
    url, _pending = auth.oauth.create_authorization_url(
        state=state,
        prompt=safe_prompt,
        return_to=safe_return_to,
    )
    response = HttpResponseRedirect(url)
    _apply_cookie(response, browser_cookie)
    return response


@require_GET
def callback_view(request: Any) -> HttpResponse:
    auth = get_django_auth()
    code = request.GET.get("code", "")
    state = request.GET.get("state", "")
    iss = request.GET.get("iss")
    try:
        cookie_name = require_browser_authorization(auth.config, state, request.COOKIES)
        result = auth.oauth.exchange_code(code, state=state, iss=iss)
        session = auth.sessions.create_session(result.tokens, result.user)
    except AuthError as exc:
        return JsonResponse(error_payload(exc), status=error_to_http_status(exc))
    target = validate_return_url(request.GET.get("return_to") or result.return_to, auth.config)
    resp = HttpResponseRedirect(target)
    resp.delete_cookie(cookie_name, path="/", samesite="Lax")
    sess_cookie, csrf_cookie = auth.sessions.cookies(session)
    _apply_cookie(resp, sess_cookie)
    _apply_cookie(resp, csrf_cookie)
    return resp


@csrf_exempt
@require_POST
def logout_view(request: Any) -> HttpResponse:
    auth = get_django_auth()
    sid = request.COOKIES.get(auth.config.cookie_name)
    if sid:
        try:
            csrf = request.headers.get(auth.config.csrf_header_name)
            auth.sessions.authenticate(sid, csrf_token=csrf, verify_csrf=True)
            auth.sessions.logout_local(sid)
        except AuthError as exc:
            return JsonResponse(error_payload(exc), status=error_to_http_status(exc))
    resp = JsonResponse({"logged_out": True})
    _clear_cookies(resp, auth)
    return resp


@csrf_exempt
@require_POST
def logout_global_view(request: Any) -> HttpResponse:
    auth = get_django_auth()
    sid = request.COOKIES.get(auth.config.cookie_name)
    if sid:
        try:
            csrf = request.headers.get(auth.config.csrf_header_name)
            auth.sessions.authenticate(sid, csrf_token=csrf, verify_csrf=True)
        except AuthError as exc:
            return JsonResponse(error_payload(exc), status=error_to_http_status(exc))
    logout_url = auth.sessions.logout_global(sid or "")
    resp = JsonResponse({"logout_url": logout_url})
    _clear_cookies(resp, auth)
    return resp


@require_GET
def session_view(request: Any) -> HttpResponse:
    auth = get_django_auth()
    sid = request.COOKIES.get(auth.config.cookie_name)
    if not sid:
        exc = AuthenticationError("Authentication required")
        return JsonResponse(error_payload(exc), status=401)
    try:
        session, decision = auth.sessions.authenticate(sid)
    except AuthError as exc:
        return JsonResponse(error_payload(exc), status=error_to_http_status(exc))
    assert decision.user is not None
    return JsonResponse(
        {
            "authenticated": True,
            "expires_at": session.expires_at.isoformat(),
            "user": user_profile_dict(decision.user),
        }
    )


@require_GET
def me_view(request: Any) -> HttpResponse:
    auth = get_django_auth()
    sid = request.COOKIES.get(auth.config.cookie_name)
    if not sid:
        exc = AuthenticationError("Authentication required")
        return JsonResponse(error_payload(exc), status=401)
    try:
        session, decision = auth.sessions.authenticate(sid)
    except AuthError as exc:
        return JsonResponse(error_payload(exc), status=error_to_http_status(exc))
    assert decision.user is not None
    try:
        profile = auth.profile.get_profile(session.tokens.access_token)
        return JsonResponse(user_profile_dict(decision.user.with_profile(profile)))
    except AuthError:
        return JsonResponse(user_profile_dict(decision.user))


@require_GET
def avatar_view(request: Any) -> HttpResponse:
    auth = get_django_auth()
    sid = request.COOKIES.get(auth.config.cookie_name)
    if not sid:
        exc = AuthenticationError("Authentication required")
        return JsonResponse(error_payload(exc), status=401)
    try:
        session, _ = auth.sessions.authenticate(sid)
        profile = auth.profile.get_profile(session.tokens.access_token)
        pic = auth.profile.get_avatar(
            session.tokens.access_token,
            subject=profile.subject,
            profile_version=profile.profile_version or 1,
        )
    except AuthError as exc:
        return JsonResponse(error_payload(exc), status=error_to_http_status(exc))
    resp = HttpResponse(pic.content, content_type=pic.content_type)
    resp["Cache-Control"] = "no-store"
    resp["X-Content-Type-Options"] = "nosniff"
    return resp


@require_GET
def profile_view(request: Any) -> HttpResponse:
    auth = get_django_auth()
    safe_ret = validate_return_url(request.GET.get("return_to"), auth.config)
    return HttpResponseRedirect(auth.profile.build_profile_url(return_to=safe_ret))


@csrf_exempt
@require_POST
def backchannel_logout_view(request: Any) -> HttpResponse:
    auth = get_django_auth()
    logout_token = request.POST.get("logout_token")
    if not isinstance(logout_token, str) or not logout_token:
        return JsonResponse({"error": {"code": "invalid_request"}}, status=400)
    try:
        res = auth.backchannel.process(logout_token, auth.sessions)
    except AuthError as exc:
        return JsonResponse(error_payload(exc), status=error_to_http_status(exc))
    return JsonResponse({"status": res.status, "revoked_sessions": res.revoked_sessions})


@csrf_exempt
@require_POST
def data_deletion_view(request: Any) -> HttpResponse:
    auth = get_django_auth()
    try:
        body = json.loads(request.body.decode("utf-8"))
        res = auth.data_deletion.handle_request(body)
    except AuthError as exc:
        return JsonResponse(error_payload(exc), status=error_to_http_status(exc))
    except ValueError:
        return JsonResponse({"error": {"code": "invalid_json"}}, status=400)
    return JsonResponse(res)


@require_GET
def data_deletion_status_view(request: Any) -> HttpResponse:
    auth = get_django_auth()
    return JsonResponse(
        {
            "ready": auth.data_deletion.has_handler,
            "contract_version": "1.0",
        }
    )


@require_GET
def registration_status_view(request: Any) -> HttpResponse:
    auth = get_django_auth()
    return JsonResponse(safe_registration_status(auth))
