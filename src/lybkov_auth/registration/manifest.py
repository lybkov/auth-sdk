"""Manifest builder and JSON loader for Auth App Registration Contract 1.0."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ..config import AuthConfig
from ..exceptions import ConfigurationError
from ..models.registration import AppManifest, ManifestPermission

_FORBIDDEN_MANIFEST_KEYS = frozenset(
    {
        "client_secret",
        "secret",
        "password",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "private_key",
        "signing_key",
    }
)


def _scan_forbidden_keys(obj: Any) -> None:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if str(k).lower() in _FORBIDDEN_MANIFEST_KEYS:
                raise ConfigurationError(f"secrets_not_allowed_in_manifest: {k}")
            _scan_forbidden_keys(v)
    elif isinstance(obj, list):
        for item in obj:
            _scan_forbidden_keys(item)


def build_manifest_from_config(config: AuthConfig) -> AppManifest:
    """Construct and validate an AppManifest from AuthConfig."""
    if not config.application_slug:
        raise ConfigurationError("application_slug is required to build registration manifest")
    if not config.application_name:
        raise ConfigurationError("application_name is required to build registration manifest")
    if not config.application_url:
        raise ConfigurationError("application_url is required to build registration manifest")
    redirect_uris = (
        (config.redirect_uri,)
        if config.redirect_uri
        else (f"{config.application_url.rstrip('/')}/auth/callback",)
    )
    grant_types = (
        ("authorization_code", "refresh_token")
        if "offline_access" in config.scopes
        else ("authorization_code",)
    )
    permissions = tuple(
        ManifestPermission(code=code, description=desc) for code, desc in config.permissions
    )
    manifest = AppManifest(
        app_id=config.application_slug,
        name=config.application_name,
        description=config.application_description or config.application_name,
        app_url=config.application_url,
        redirect_uris=redirect_uris,
        client_type=config.client_type,
        scopes=config.scopes,
        permissions=permissions,
        grant_types=grant_types,
    )
    manifest.validate()
    return manifest


def load_manifest_file(path: str | Path) -> AppManifest:
    """Load and validate an app-manifest.json file."""
    file_path = Path(path)
    try:
        raw = json.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigurationError(f"Failed to read manifest file: {exc}") from exc
    if not isinstance(raw, Mapping):
        raise ConfigurationError("Manifest must be a JSON object")
    _scan_forbidden_keys(raw)
    perms_raw = raw.get("permissions", [])
    if not isinstance(perms_raw, list):
        raise ConfigurationError("Manifest permissions must be a list")
    permissions = tuple(
        ManifestPermission(
            code=str(item.get("code", "")),
            description=str(item.get("description", "")),
        )
        for item in perms_raw
        if isinstance(item, Mapping)
    )
    client_type_raw = str(raw.get("client_type", "confidential"))
    manifest = AppManifest(
        app_id=str(raw.get("app_id", "")),
        name=str(raw.get("name", "")),
        description=str(raw.get("description", "")),
        app_url=str(raw.get("app_url", "")),
        redirect_uris=tuple(str(u) for u in (raw.get("redirect_uris") or ())),
        client_type="public" if client_type_raw == "public" else "confidential",
        scopes=tuple(str(s) for s in (raw.get("scopes") or ())),
        permissions=permissions,
        grant_types=tuple(str(g) for g in (raw.get("grant_types") or ())),
        contract_version=str(raw.get("contract_version", "1.0")),
    )
    manifest.validate()
    return manifest
