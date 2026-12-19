"""Verify documentation completeness, alignment, and runnable examples (T65, R35, TEST-04)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

import lybkov_auth
from lybkov_auth import AsyncAuthClient, AuthClient, AuthConfig

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_required_documentation_files_exist_t65() -> None:
    expected_docs = (
        "INTEGRATION_GUIDE.md",
        "CONFIGURATION.md",
        "REGISTRATION.md",
        "CREDENTIALS.md",
        "AUTHORIZATION.md",
        "SESSIONS.md",
        "STORAGE_ADAPTERS.md",
        "DATA_DELETION.md",
        "DIAGNOSTICS.md",
        "MIGRATION.md",
        "SECURITY.md",
        "API_REFERENCE.md",
        "FASTAPI_INTEGRATION.md",
        "DJANGO_INTEGRATION.md",
        "DRF_INTEGRATION.md",
        "FRONTEND_BFF_CONTRACT.md",
        "STORAGE_MIGRATION.md",
        "DEPLOYMENT.md",
        "COMPATIBILITY.md",
        "TROUBLESHOOTING.md",
    )
    for name in expected_docs:
        path = REPO_ROOT / "docs" / name
        assert path.is_file(), f"Missing doc: {name}"
        assert path.read_text(encoding="utf-8").strip()


def test_client_attributes_and_public_exports_match_docs_t65() -> None:
    slug = "doc-check"
    cfg = AuthConfig(issuer="https://auth.lybkov.ru", application_slug=slug)
    expected_attrs = (
        "discovery",
        "registration",
        "credentials",
        "oauth",
        "backchannel",
        "access",
        "ws_guard",
        "sessions",
        "profile",
        "data_deletion",
        "diagnostics",
    )
    with AuthClient(cfg) as sync_client:
        for attr in expected_attrs:
            assert hasattr(sync_client, attr), f"AuthClient missing {attr}"
    async_client = AsyncAuthClient(cfg)
    for attr in expected_attrs:
        assert hasattr(async_client, attr), f"AsyncAuthClient missing {attr}"

    for sym in lybkov_auth.__all__:
        assert hasattr(lybkov_auth, sym)


def test_runnable_examples_import_and_build_r35(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("LYBKOV_AUTH_STORAGE_ENCRYPTION_KEY", "ZmZm" * 10 + "ZmY=")
    for rel in (
        "examples/core_sync/app.py",
        "examples/core_async/app.py",
        "examples/fastapi/app.py",
        "examples/django/app.py",
        "examples/drf/app.py",
    ):
        path = REPO_ROOT / rel
        assert path.is_file(), f"Missing example: {rel}"
        spec = importlib.util.spec_from_file_location(f"ex_{path.parent.name}", path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        if hasattr(mod, "build_client"):
            c = mod.build_client()
            assert c is not None
            if hasattr(c, "close"):
                c.close()
        elif hasattr(mod, "create_example_app"):
            app, _auth = mod.create_example_app()
            assert app is not None
