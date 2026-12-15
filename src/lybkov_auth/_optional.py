"""Optional dependency import helper with clear installation instructions."""

from __future__ import annotations

import importlib
from types import ModuleType

from .exceptions import ConfigurationError


def require_optional(module_name: str, extra: str) -> ModuleType:
    """Import an optional dependency or raise ConfigurationError with install hint."""
    try:
        return importlib.import_module(module_name)
    except ImportError as exc:
        raise ConfigurationError(
            f"Optional dependency '{module_name}' is required. "
            f'Install it with: pip install "lybkov-auth[{extra}]"'
        ) from exc
