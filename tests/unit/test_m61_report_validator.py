"""Negative and positive tests for scripts/validate_reports.py."""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts.validate_reports import load_junit_results, validate_test_matrix


def _setup_fixture(
    tmp_path: Path, junit_body: str, row_line: str
) -> tuple[Path, Path, dict[str, str]]:
    repo = tmp_path / "repo"
    reports = tmp_path / "REPORTS"
    (repo / "tests" / "unit").mkdir(parents=True)
    (repo / "tests" / "unit" / "test_sample.py").write_text(
        "def test_ok(): pass\n", encoding="utf-8"
    )
    (reports / "LOGS").mkdir(parents=True)
    (reports / "LOGS" / "run.log").write_text("ok\n", encoding="utf-8")
    junit_path = reports / "LOGS" / "unit.xml"
    junit_path.write_text(junit_body, encoding="utf-8")
    matrix = reports / "M_TEST.md"
    header = (
        "| ID | Requirement | Test file | Test node ID | Command | Environment | "
        "Expected | Actual | Evidence | Commit | Status |\n"
    )
    matrix.write_text(
        header + "|---|---|---|---|---|---|---|---|---|---|---|\n" + row_line + "\n",
        encoding="utf-8",
    )
    return repo, reports, load_junit_results([junit_path])


def test_validator_positive_and_negative_cases(tmp_path: Path) -> None:
    junit_pass = (
        "<testsuite><testcase classname='tests.unit.test_sample' name='test_ok'/></testsuite>"
    )
    good_row = (
        "| T01 | Real requirement check | tests/unit/test_sample.py | "
        "tests/unit/test_sample.py::test_ok | pytest | py3.11 | pass | pass | "
        "LOGS/run.log | abc123 | PASS |"
    )
    repo, reports, junit = _setup_fixture(tmp_path, junit_pass, good_row)
    assert validate_test_matrix(
        reports / "M_TEST.md",
        expected_ids=["T01"],
        repo_root=repo,
        reports_root=reports,
        junit_results=junit,
        expected_commit="abc123",
    ) == ["T01"]

    # 1. Missing test file
    r1, rp1, j1 = _setup_fixture(
        tmp_path / "c1",
        junit_pass,
        good_row.replace("tests/unit/test_sample.py | ", "tests/unit/missing.py | ", 1),
    )
    with pytest.raises(ValueError, match="missing test file"):
        validate_test_matrix(
            rp1 / "M_TEST.md",
            expected_ids=["T01"],
            repo_root=r1,
            reports_root=rp1,
            junit_results=j1,
            expected_commit="abc123",
        )

    # 2. Non-existent node ID
    r2, rp2, j2 = _setup_fixture(
        tmp_path / "c2", junit_pass, good_row.replace("::test_ok", "::test_nope")
    )
    with pytest.raises(ValueError, match="not found in JUnit XML"):
        validate_test_matrix(
            rp2 / "M_TEST.md",
            expected_ids=["T01"],
            repo_root=r2,
            reports_root=rp2,
            junit_results=j2,
            expected_commit="abc123",
        )

    # 3. Fake PASS when JUnit has skipped
    junit_skip = (
        "<testsuite><testcase classname='tests.unit.test_sample' name='test_ok'>"
        "<skipped/></testcase></testsuite>"
    )
    r3, rp3, j3 = _setup_fixture(tmp_path / "c3", junit_skip, good_row)
    with pytest.raises(ValueError, match="fake PASS"):
        validate_test_matrix(
            rp3 / "M_TEST.md",
            expected_ids=["T01"],
            repo_root=r3,
            reports_root=rp3,
            junit_results=j3,
            expected_commit="abc123",
        )

    # 4. Wrong commit
    with pytest.raises(ValueError, match="commit mismatch"):
        validate_test_matrix(
            reports / "M_TEST.md",
            expected_ids=["T01"],
            repo_root=repo,
            reports_root=reports,
            junit_results=junit,
            expected_commit="deadbeef",
        )

    # 5. Missing expected ID
    with pytest.raises(ValueError, match="ID mismatch"):
        validate_test_matrix(
            reports / "M_TEST.md",
            expected_ids=["T01", "T02"],
            repo_root=repo,
            reports_root=reports,
            junit_results=junit,
            expected_commit="abc123",
        )

    # 6. Placeholder requirement text
    r6, rp6, j6 = _setup_fixture(
        tmp_path / "c6",
        junit_pass,
        good_row.replace("Real requirement check", "FastAPI adapter scenario F11"),
    )
    with pytest.raises(ValueError, match="placeholder text"):
        validate_test_matrix(
            rp6 / "M_TEST.md",
            expected_ids=["T01"],
            repo_root=r6,
            reports_root=rp6,
            junit_results=j6,
            expected_commit="abc123",
        )
