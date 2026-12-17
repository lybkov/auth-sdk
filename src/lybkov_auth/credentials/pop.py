"""Ed25519 Proof-of-Possession (PoP) keypair and JWT assertion helpers."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Mapping
from typing import Any
from uuid import uuid4

from joserfc import jwk, jwt

from ..exceptions import CredentialsError

POP_ALG = "Ed25519"
POP_AUDIENCE = "auth:app-credentials"
INTENT_POP_AUDIENCE = "auth:app-connect-intent"
REFRESH_RECOVERY_AUDIENCE = "auth:oauth-refresh-recovery"
POP_TTL_SECONDS = 60
_ZERO_UUID = "00000000-0000-0000-0000-000000000000"


def generate_instance_keypair() -> tuple[dict[str, Any], dict[str, Any]]:
    """Generate an Ed25519 OKP JWK keypair. Returns (private_jwk, public_jwk)."""
    key = jwk.OKPKey.generate_key("Ed25519")
    return dict(key.as_dict(private=True)), dict(key.as_dict(private=False))


def jwk_thumbprint(public_jwk: Mapping[str, Any]) -> str:
    """Compute RFC 7638 SHA-256 JWK thumbprint for an OKP Ed25519 public key."""
    key = jwk.OKPKey.import_key(dict(public_jwk))
    return str(key.thumbprint())


def sign_pop_assertion(
    private_jwk: Mapping[str, Any],
    *,
    app_id: str,
    request_id: str,
    op: str,
    client_id: str | None = None,
    challenge_id: str | None = None,
    new_key_thumbprint: str | None = None,
    ttl_seconds: int = POP_TTL_SECONDS,
) -> str:
    """Sign an Ed25519 PoP assertion for ``/register-requests/{id}/*`` endpoints."""
    if not private_jwk:
        raise CredentialsError("Instance private key is not initialized")
    now = int(time.time())
    key = jwk.OKPKey.import_key(dict(private_jwk))
    claims: dict[str, Any] = {
        "iss": app_id,
        "aud": POP_AUDIENCE,
        "req": str(request_id),
        "app": app_id,
        "op": op,
        "client_id": client_id or _ZERO_UUID,
        "challenge_id": challenge_id,
        "jti": str(uuid4()),
        "iat": now,
        "exp": now + min(ttl_seconds, POP_TTL_SECONDS),
    }
    if new_key_thumbprint is not None:
        claims["new_key_thumbprint"] = new_key_thumbprint
    return str(jwt.encode({"alg": POP_ALG}, claims, key, algorithms=[POP_ALG]))


def compute_registration_request_hash(
    *,
    manifest: Mapping[str, Any],
    verification_method: str,
    challenge_id: str | None = None,
    oauth_client_id: str | None = None,
    return_to: str | None = None,
    state: str | None = None,
) -> str:
    canonical = json.dumps(
        {
            "manifest": dict(manifest),
            "verification_method": verification_method,
            "challenge_id": challenge_id,
            "oauth_client_id": oauth_client_id,
            "return_to": return_to,
            "state": state,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sign_intent_pop_assertion(
    private_jwk: Mapping[str, Any],
    *,
    app_id: str,
    return_to: str | None = None,
    state: str | None = None,
    state_hash: str | None = None,
    operation_id: str | None = None,
    request_hash: str | None = None,
    ttl_seconds: int = POP_TTL_SECONDS,
) -> str:
    """Sign an Ed25519 PoP assertion for ``POST /register-requests/intents`` and recovery."""
    if not private_jwk:
        raise CredentialsError("Instance private key is not initialized")
    now = int(time.time())
    key = jwk.OKPKey.import_key(dict(private_jwk))
    resolved_state_hash = (
        state_hash
        if state_hash is not None
        else (hashlib.sha256(state.encode("utf-8")).hexdigest() if state is not None else None)
    )
    claims: dict[str, Any] = {
        "iss": app_id,
        "aud": INTENT_POP_AUDIENCE,
        "app": app_id,
        "op": "intent",
        "return_to": return_to,
        "state_hash": resolved_state_hash,
        "jti": str(uuid4()),
        "iat": now,
        "exp": now + min(ttl_seconds, POP_TTL_SECONDS),
    }
    if operation_id is not None:
        claims["operation_id"] = operation_id
    if request_hash is not None:
        claims["request_hash"] = request_hash
    return str(jwt.encode({"alg": POP_ALG}, claims, key, algorithms=[POP_ALG]))


def public_jwk_from_private(private_jwk: Mapping[str, Any]) -> dict[str, Any]:
    """Derive the public JWK from an Ed25519 private JWK."""
    if not private_jwk:
        raise CredentialsError("Instance private key is not initialized")
    key = jwk.OKPKey.import_key(dict(private_jwk))
    return dict(key.as_dict(private=False))


def canonical_json(data: Mapping[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def sign_refresh_recovery_proof(
    *,
    client_id: str,
    operation_id: str,
    refresh_token: str,
    instance_private_jwk: Mapping[str, Any] | None = None,
    ttl_seconds: int = POP_TTL_SECONDS,
) -> tuple[str, str]:
    """Sign a single-use Ed25519 Refresh Recovery proof JWT and return (jwt, binding_key_id)."""
    if not instance_private_jwk:
        raise CredentialsError(
            "Refresh Recovery requires a registered Ed25519 instance_private_jwk"
        )
    now = int(time.time())
    rth = hashlib.sha256(refresh_token.encode("ascii")).hexdigest()
    claims: dict[str, Any] = {
        "iss": client_id,
        "aud": REFRESH_RECOVERY_AUDIENCE,
        "op": "refresh_recovery",
        "client_id": client_id,
        "idempotency_key": operation_id,
        "rth": rth,
        "jti": str(uuid4()),
        "iat": now,
        "exp": now + min(max(1, ttl_seconds), POP_TTL_SECONDS),
    }
    key = jwk.OKPKey.import_key(dict(instance_private_jwk))
    token = str(
        jwt.encode(
            {"alg": POP_ALG, "typ": "refresh-recovery-pop+jwt"},
            claims,
            key,
            algorithms=[POP_ALG],
        )
    )
    return token, f"ed25519:{key.thumbprint()}"
