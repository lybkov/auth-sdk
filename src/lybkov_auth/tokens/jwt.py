"""JWT decoding and RS256 JWKS signature verification helpers."""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Mapping
from typing import Any

from joserfc import jwk, jwt
from joserfc.errors import JoseError

from ..exceptions import ResponseValidationError, TokenValidationError


def decode_jwt_header(token: str) -> dict[str, Any]:
    """Decode the unverified JOSE header of a compact JWT."""
    try:
        segment = token.split(".", 1)[0]
        padding = "=" * (-len(segment) % 4)
        payload = json.loads(base64.urlsafe_b64decode(segment + padding))
    except (ValueError, binascii.Error, json.JSONDecodeError):
        raise TokenValidationError("Malformed JWT header") from None
    if not isinstance(payload, dict):
        raise TokenValidationError("Malformed JWT header")
    return payload


def extract_jwks_keys(payload: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Extract usable RS256 signing keys from a JWKS document."""
    keys = payload.get("keys")
    if not isinstance(keys, list):
        raise ResponseValidationError("JWKS has no keys")
    result: dict[str, dict[str, Any]] = {}
    for item in keys:
        if not isinstance(item, dict):
            continue
        kid = item.get("kid")
        if not isinstance(kid, str) or not kid:
            continue
        if item.get("kty") != "RSA" or item.get("use", "sig") != "sig":
            continue
        result[kid] = {str(k): v for k, v in item.items()}
    if not result:
        raise ResponseValidationError("JWKS has no usable signing keys")
    return result


def verify_jwt_with_jwks(
    token: str,
    keys: Mapping[str, dict[str, Any]],
    *,
    allowed_algorithms: tuple[str, ...] = ("RS256",),
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify a JWT signature against a JWKS key dictionary. Returns (header, claims)."""
    header = decode_jwt_header(token)
    alg = header.get("alg")
    kid = header.get("kid")
    if not isinstance(alg, str) or alg not in allowed_algorithms:
        raise TokenValidationError("Unsupported JWT signature algorithm")
    if not isinstance(kid, str) or not kid:
        raise TokenValidationError("JWT missing key identifier")
    key_params = keys.get(kid)
    if key_params is None:
        raise TokenValidationError("Unknown JWT signing key")
    try:
        key = jwk.RSAKey.import_key(key_params)
        decoded = jwt.decode(token, key, algorithms=list(allowed_algorithms))
    except JoseError:
        raise TokenValidationError("JWT signature verification failed") from None
    if not isinstance(decoded.claims, dict):
        raise TokenValidationError("Malformed JWT claims")
    return header, dict(decoded.claims)
