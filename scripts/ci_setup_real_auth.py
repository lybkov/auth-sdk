#!/usr/bin/env python3
"""Automated Real Auth M6.3.1 integration environment provisioning (FIX-03).

1. Bootstraps an isolated Owner (with TOTP) and active RS256 OIDC SigningKey in Auth DB
   using Auth's own bootstrap/keyring services (run inside Auth's backend .venv).
2. Authenticates as Owner over real HTTP endpoints (/api/v1/auth/login + /mfa/totp/verify).
3. Registers an application with an Ed25519 instance key via real App Registration Request,
   approves it via /api/v1/admin/app-requests/{id}/approve, and exchanges credentials with PoP.
4. Executes two real OAuth Authorization Code + PKCE flows (/oauth/authorize -> /oauth/interaction
   -> /oauth/token) to obtain real tokens, user_id, and app_session_id.
5. Writes LYBKOV_TEST_* environment variables to --env-file (chmod 0600) without printing secrets.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import shlex
import struct
import subprocess
import sys
import time
from pathlib import Path
from secrets import token_urlsafe
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

from lybkov_auth.credentials.pop import generate_instance_keypair, sign_pop_assertion


def _totp_now(secret_b32: str) -> str:
    key = base64.b32decode(secret_b32.upper() + "=" * ((8 - len(secret_b32) % 8) % 8))
    counter = int(time.time() // 30)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def _pkce_pair() -> tuple[str, str]:
    verifier = token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _bootstrap_auth_db(auth_backend_dir: Path, owner_password: str) -> None:
    """Bootstrap isolated Owner and active OIDC RS256 key using Auth's own .venv."""
    script = f"""
import asyncio
from pathlib import Path
from uuid import uuid4
from joserfc import jwk
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker
from auth.config import get_settings
from auth.db.oauth import SigningKey
from auth.db.session import database_engine, transaction
from auth.users.bootstrap import bootstrap
from auth.users.schemas import CreateUser

async def main() -> None:
    cfg = get_settings()
    await bootstrap(
        CreateUser(
            username="ci_owner",
            email="ci-owner@example.test",
            display_name="CI Owner",
        ),
        password={owner_password!r},
    )
    engine = database_engine(cfg)
    try:
        async with transaction(async_sessionmaker(engine, expire_on_commit=False)) as db:
            active_key = await db.scalar(select(SigningKey).where(SigningKey.status == "active"))
            if active_key is None:
                kid = str(uuid4())
                rsa = jwk.RSAKey.generate_key(2048)
                env_dir = Path(cfg.oidc_key_directory) / cfg.environment
                env_dir.mkdir(parents=True, exist_ok=True)
                kp = env_dir / f"{{kid}}.pem"
                kp.write_bytes(rsa.as_pem(private=True))
                kp.chmod(0o600)
                db.add(
                    SigningKey(
                        kid=kid,
                        algorithm="RS256",
                        public_jwk=dict(rsa.as_dict(private=False)),
                        key_path_ref=f"{{kid}}.pem",
                        environment=cfg.environment,
                        status="active",
                    )
                )
    finally:
        await engine.dispose()

asyncio.run(main())
"""  # noqa: S608
    auth_python = auth_backend_dir / ".venv" / "bin" / "python"
    proc = subprocess.run(  # noqa: S603
        [str(auth_python), "-c", script],
        cwd=str(auth_backend_dir),
        capture_output=True,
        text=True,
        env=dict(os.environ),
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Auth DB bootstrap failed: {proc.stderr or proc.stdout}")


def _oauth_pkce_flow(
    client: httpx.Client,
    auth_url: str,
    *,
    client_id: str,
    client_secret: str,
    redirect_uri: str,
    session_csrf: str,
) -> dict[str, Any]:
    verifier, challenge = _pkce_pair()
    state = token_urlsafe(24)
    nonce = token_urlsafe(24)
    r_auth = client.get(
        f"{auth_url}/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "openid profile email offline_access",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    if r_auth.status_code in (302, 303, 307):
        loc = r_auth.headers.get("location", "")
        if "code" in parse_qs(urlparse(loc).query):
            location = loc
        else:
            ctx_id = parse_qs(urlparse(loc).query).get("id", [""])[0]
            if not ctx_id:
                raise RuntimeError(f"Missing interaction context id in {loc}")
            r_int = client.post(
                f"{auth_url}/oauth/interaction",
                data={"id": ctx_id, "action": "continue"},
                headers={"X-CSRF-Token": session_csrf},
            )
            r_int.raise_for_status()
            location = r_int.json()["location"]
    else:
        raise RuntimeError(
            f"Unexpected /oauth/authorize status {r_auth.status_code}: {r_auth.text}"
        )

    qs = parse_qs(urlparse(location).query)
    if "code" not in qs:
        raise RuntimeError(f"OAuth callback missing code: {location}")
    code = qs["code"][0]

    basic = base64.b64encode(f"{client_id}:{client_secret}".encode("ascii")).decode("ascii")
    r_tok = httpx.post(
        f"{auth_url}/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        },
        headers={"Authorization": f"Basic {basic}"},
        timeout=10.0,
    )
    r_tok.raise_for_status()
    return dict(r_tok.json())


def provision_real_auth(
    *,
    auth_url: str,
    auth_backend_dir: Path | None,
    env_file: Path,
    redirect_uri: str = "http://127.0.0.1:18000/callback",
    origin: str = "http://localhost:8000",
) -> None:
    auth_url = auth_url.rstrip("/")
    owner_password = f"CiOwner!{token_urlsafe(18)}9a"

    if auth_backend_dir is not None:
        _bootstrap_auth_db(auth_backend_dir, owner_password)

    with httpx.Client(timeout=15.0, headers={"Origin": origin}) as http:
        # 1. Login as Owner via real HTTP endpoints (+ TOTP setup/verify)
        r_csrf = http.get(f"{auth_url}/api/v1/auth/csrf", params={"purpose": "login"})
        r_csrf.raise_for_status()
        login_csrf = r_csrf.json()["csrf_token"]

        r_login = http.post(
            f"{auth_url}/api/v1/auth/login",
            json={"identifier": "ci_owner", "password": owner_password},
            headers={"X-CSRF-Token": login_csrf},
        )
        if r_login.status_code not in (202, 204):
            raise RuntimeError(f"Owner login failed ({r_login.status_code}): {r_login.text}")
        if r_login.status_code == 202:
            status_str = r_login.json().get("status")
            if status_str == "mfa_setup_required":
                r_setup = http.post(
                    f"{auth_url}/api/v1/auth/mfa/totp/setup",
                    headers={"X-CSRF-Token": login_csrf},
                )
                r_setup.raise_for_status()
                totp_secret = r_setup.json()["secret"]
                r_conf = http.post(
                    f"{auth_url}/api/v1/auth/mfa/totp/confirm",
                    json={"code": _totp_now(totp_secret), "issue_session": True},
                    headers={"X-CSRF-Token": login_csrf},
                )
                if r_conf.status_code != 204:
                    raise RuntimeError(
                        f"Owner TOTP confirm failed ({r_conf.status_code}): {r_conf.text}"
                    )

        r_sc = http.get(f"{auth_url}/api/v1/auth/csrf", params={"purpose": "session"})
        r_sc.raise_for_status()
        session_csrf = r_sc.json()["csrf_token"]

        # 2. Generate Ed25519 instance keypair for Refresh Recovery & PoP
        priv_jwk, pub_jwk = generate_instance_keypair()

        # 3. Create App Registration Request via real HTTP endpoint
        slug = f"ci-sdk-{token_urlsafe(6).lower().replace('_', '-')}"
        r_req = http.post(
            f"{auth_url}/api/v1/applications/register-requests",
            json={
                "verification_method": "admin_manual",
                "instance_public_key": pub_jwk,
                "manifest": {
                    "contract_version": "1.0",
                    "app_id": slug,
                    "name": f"CI SDK App {slug}",
                    "description": "Automated CI integration test client",
                    "app_url": "http://127.0.0.1:18000",
                    "redirect_uris": [redirect_uri],
                    "scopes": ["openid", "profile", "email", "offline_access"],
                    "permissions": [],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "client_type": "confidential",
                },
            },
            headers={"X-CSRF-Token": session_csrf},
        )
        if r_req.status_code not in (200, 201, 202):
            raise RuntimeError(f"App register request failed ({r_req.status_code}): {r_req.text}")
        request_id = r_req.json()["request_id"]

        # 4. Approve App Request as Owner via real admin endpoint
        r_app = http.post(
            f"{auth_url}/api/v1/admin/app-requests/{request_id}/approve",
            json={},
            headers={"X-CSRF-Token": session_csrf},
        )
        if r_app.status_code != 200:
            raise RuntimeError(f"App request approve failed ({r_app.status_code}): {r_app.text}")

        oauth_client_id = str(r_app.json()["oauth_client_id"])

        # 5. Exchange credentials with Ed25519 PoP
        pop = sign_pop_assertion(
            priv_jwk,
            app_id=slug,
            request_id=request_id,
            op="exchange",
            client_id=oauth_client_id,
        )
        r_ex = http.post(
            f"{auth_url}/api/v1/applications/register-requests/{request_id}/exchange-credentials",
            json={"assertion": pop},
            headers={"X-CSRF-Token": session_csrf},
        )
        if r_ex.status_code != 200:
            raise RuntimeError(f"Credential exchange failed ({r_ex.status_code}): {r_ex.text}")
        creds = r_ex.json()
        client_id = creds["client_id"]
        client_secret = creds["client_secret"]

        # 6. Execute two real OAuth Authorization Code + PKCE flows
        tok1 = _oauth_pkce_flow(
            http,
            auth_url,
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            session_csrf=session_csrf,
        )
        tok2 = _oauth_pkce_flow(
            http,
            auth_url,
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            session_csrf=session_csrf,
        )
        tok3 = _oauth_pkce_flow(
            http,
            auth_url,
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            session_csrf=session_csrf,
        )
        tok4 = _oauth_pkce_flow(
            http,
            auth_url,
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            session_csrf=session_csrf,
        )

        # Extract user_id & app_session_id via real /oauth/introspect
        basic = base64.b64encode(f"{client_id}:{client_secret}".encode("ascii")).decode("ascii")
        r_intro = http.post(
            f"{auth_url}/oauth/introspect",
            data={"token": tok1["access_token"]},
            headers={"Authorization": f"Basic {basic}"},
        )
        r_intro.raise_for_status()
        intro = r_intro.json()
        user_id = str(intro.get("sub") or "")
        app_session_id = str(intro.get("sid") or "")
        if not user_id or not app_session_id:
            raise RuntimeError(f"Introspection missing sub/sid: {intro}")

    env_vars = {
        "LYBKOV_REAL_AUTH_URL": auth_url,
        "LYBKOV_TEST_ISSUER": auth_url,
        "LYBKOV_TEST_CLIENT_ID": client_id,
        "LYBKOV_TEST_CLIENT_SECRET": client_secret,
        "LYBKOV_TEST_INSTANCE_PRIVATE_JWK": json.dumps(priv_jwk),
        "LYBKOV_TEST_ACCESS_TOKEN": tok1["access_token"],
        "LYBKOV_TEST_REFRESH_TOKEN": tok1["refresh_token"],
        "LYBKOV_TEST_REFRESH_TOKEN_CRASH": tok2["refresh_token"],
        "LYBKOV_TEST_REFRESH_TOKEN_STORAGES": tok3["refresh_token"],
        "LYBKOV_TEST_REFRESH_TOKEN_ADAPTERS": tok4["refresh_token"],
        "LYBKOV_TEST_USER_ID": user_id,
        "LYBKOV_TEST_APP_SESSION_ID": app_session_id,
    }
    env_file.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"export {k}={shlex.quote(v)}" for k, v in env_vars.items()]
    env_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    env_file.chmod(0o600)
    print(f"PROVISIONED_REAL_AUTH_CLIENT client_id={client_id} env_file={env_file}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--auth-url", required=True)
    parser.add_argument("--auth-backend-dir", type=Path, default=None)
    parser.add_argument("--env-file", type=Path, required=True)
    parser.add_argument("--origin", default="http://localhost:8000")
    args = parser.parse_args()
    provision_real_auth(
        auth_url=args.auth_url,
        auth_backend_dir=args.auth_backend_dir,
        env_file=args.env_file,
        origin=args.origin,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
