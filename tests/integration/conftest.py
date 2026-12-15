"""Integration test guardrails (FIX-04): forbid skipping mandatory tests in CI."""

from __future__ import annotations

import os
from typing import Any

import pytest

_SKIPPED_IN_CI: list[str] = []


def require_integration_env(name: str) -> str:
    """Return required env var; fail immediately (never skip) when LYBKOV_REQUIRE_INTEGRATION=1."""
    val = os.getenv(name, "")
    if not val and os.getenv("LYBKOV_REQUIRE_INTEGRATION") == "1":
        pytest.fail(f"REQUIRED_INTEGRATION_ENV_MISSING: {name}")
    return val


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[Any]) -> Any:
    outcome = yield
    report = outcome.get_result()
    if (
        os.getenv("LYBKOV_REQUIRE_INTEGRATION") == "1"
        and report.skipped
    ):
        _SKIPPED_IN_CI.append(f"{item.nodeid} ({call.when})")


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    if os.getenv("LYBKOV_REQUIRE_INTEGRATION") == "1" and _SKIPPED_IN_CI:
        session.exitstatus = 1
        sys_err = "\n".join(f"  - {item}" for item in _SKIPPED_IN_CI)
        print(
            f"\nERROR: {len(_SKIPPED_IN_CI)} mandatory integration test(s) were skipped "
            f"under LYBKOV_REQUIRE_INTEGRATION=1:\n{sys_err}"
        )
