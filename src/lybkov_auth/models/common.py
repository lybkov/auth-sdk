"""Common time and coercion utilities for SDK models."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID


def utcnow() -> datetime:
    return datetime.now(UTC)


def parse_datetime(value: Any) -> datetime | None:
    if value is None or isinstance(value, datetime):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return None


def parse_timestamp(value: Any) -> datetime | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(value, UTC)
    return None


def str_or_none(value: Any) -> str | None:
    return str(value) if isinstance(value, str) and value else None


def uuid_text(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    return str(UUID(value))
