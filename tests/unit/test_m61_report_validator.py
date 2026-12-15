"""Positive and all 9 negative tests for scripts/validate_reports.py (FIX-04)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.validate_reports import (
    load_junit_results,
    validate_acceptance_matrix,
    validate_non_pytest_evidence,
    validate_test_matrix,
)


def _setup_fixture(
    tmp_path: Path, junit_body: str, row_line: str
) -> tuple[Path, Path, dict[str, tuple[str, str]]]:
    repo = tmp_path / "repo"
    reports = tmp_path / "REPORTS"
    (repo / "tests" / "unit").mkdir(parents=True)
    (repo / "tests" / "unit" / "test_sample.py").write_text(
        "def test_ok(): pass\n", encoding="utf-8"
    )
    (reports / "LOGS" / "gitleaks").mkdir(parents=True)
    (reports / "LOGS" / "ci").mkdir(parents=True)
    (reports / "LOGS" / "unit_tests.log").write_text("1 passed\n", encoding="utf-8")
    (reports / "LOGS" / "integration_real_auth.log").write_text("1 passed\n", encoding="utf-8")
    (reports / "LOGS" / "gitleaks" / "gitleaks.log").write_text(
        "v8.30.1\nno leaks found\n", encoding="utf-8"
    )
    (reports / "LOGS" / "ci" / "github_actions_run.json").write_text(
        json.dumps(
            {
                "head_sha": "abc123",
                "conclusion": "success",
                "jobs": [{"name": "test-and-build", "conclusion": "success"}],
                "real_auth_deployed": True,
                "auth_commit_sha": "auth123",
                "refresh_recovery_verified": True,
            }
        ),
        encoding="utf-8",
    )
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


def test_validator_positive_and_all_9_negative_cases(tmp_path: Path) -> None:
    junit_pass = (
        "<testsuite><testcase classname='tests.unit.test_sample' name='test_ok'/></testsuite>"
    )
    good_row = (
        "| T01 | Real requirement check | tests/unit/test_sample.py | "
        "tests/unit/test_sample.py::test_ok | pytest | py3.11 | pass | pass | "
        "LOGS/unit_tests.log | abc123 | PASS |"
    )
    reg = {"T01": "Real requirement check"}
    repo, reports, junit = _setup_fixture(tmp_path, junit_pass, good_row)

    assert validate_test_matrix(
        reports / "M_TEST.md",
        expected_registry=reg,
        repo_root=repo,
        reports_root=reports,
        junit_results=junit,
        expected_commit="abc123",
    ) == ["T01"]
    validate_non_pytest_evidence(reports, expected_commit="abc123")

    # 1. Wrong requirement name
    r1, rp1, j1 = _setup_fixture(
        tmp_path / "n1",
        junit_pass,
        good_row.replace("Real requirement check", "Different title"),
    )
    with pytest.raises(ValueError, match="wrong requirement name"):
        validate_test_matrix(
            rp1 / "M_TEST.md",
            expected_registry=reg,
            repo_root=r1,
            reports_root=rp1,
            junit_results=j1,
            expected_commit="abc123",
        )

    # 2. Non-existent test node ID
    r2, rp2, j2 = _setup_fixture(
        tmp_path / "n2", junit_pass, good_row.replace("::test_ok", "::test_missing")
    )
    with pytest.raises(ValueError, match="not found in JUnit XML"):
        validate_test_matrix(
            rp2 / "M_TEST.md",
            expected_registry=reg,
            repo_root=r2,
            reports_root=rp2,
            junit_results=j2,
            expected_commit="abc123",
        )

    # 3. Missing evidence log file
    r3, rp3, j3 = _setup_fixture(
        tmp_path / "n3",
        junit_pass,
        good_row.replace("LOGS/unit_tests.log", "LOGS/missing.log"),
    )
    with pytest.raises(ValueError, match="missing evidence file"):
        validate_test_matrix(
            rp3 / "M_TEST.md",
            expected_registry=reg,
            repo_root=r3,
            reports_root=rp3,
            junit_results=j3,
            expected_commit="abc123",
        )

    # 4. Log from a different test suite (integration log cited for unit.xml node)
    r4, rp4, j4 = _setup_fixture(
        tmp_path / "n4",
        junit_pass,
        good_row.replace("LOGS/unit_tests.log", "LOGS/integration_real_auth.log"),
    )
    with pytest.raises(ValueError, match="evidence mismatch"):
        validate_test_matrix(
            rp4 / "M_TEST.md",
            expected_registry=reg,
            repo_root=r4,
            reports_root=rp4,
            junit_results=j4,
            expected_commit="abc123",
        )

    # 5. Wrong commit
    with pytest.raises(ValueError, match="commit mismatch"):
        validate_test_matrix(
            reports / "M_TEST.md",
            expected_registry=reg,
            repo_root=repo,
            reports_root=reports,
            junit_results=junit,
            expected_commit="deadbeef",
        )

    # 6. Fake PASS when JUnit is skipped
    junit_skip = (
        "<testsuite><testcase classname='tests.unit.test_sample' name='test_ok'>"
        "<skipped/></testcase></testsuite>"
    )
    r6, rp6, j6 = _setup_fixture(tmp_path / "n6", junit_skip, good_row)
    with pytest.raises(ValueError, match="fake PASS"):
        validate_test_matrix(
            rp6 / "M_TEST.md",
            expected_registry=reg,
            repo_root=r6,
            reports_root=rp6,
            junit_results=j6,
            expected_commit="abc123",
        )

    # 7. PASS with unsuccessful CI
    (reports / "LOGS" / "ci" / "github_actions_run.json").write_text(
        json.dumps({"head_sha": "abc123", "conclusion": "failure"}), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="not successful"):
        validate_non_pytest_evidence(reports, expected_commit="abc123")

    # 8. PASS with missing gitleaks log
    (reports / "LOGS" / "gitleaks" / "gitleaks.log").unlink()
    with pytest.raises(ValueError, match="Missing official gitleaks log"):
        validate_non_pytest_evidence(reports, expected_commit="abc123")

    # 9. Placeholder acceptance criterion
    ac_path = reports / "M_AC.md"
    ac_path.write_text(
        "| ID | Criterion | Evidence | Verdict |\n"
        "|---|---|---|---|\n"
        "| A01 | Критерий приёмки A01 | ev | PASS |\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="placeholder acceptance criterion"):
        validate_acceptance_matrix(ac_path, expected_registry={"A01": "Критерий приёмки A01"})

    # 10. Skipped CI job
    (reports / "LOGS" / "gitleaks" / "gitleaks.log").write_text(
        "v8.30.1\nno leaks found\n", encoding="utf-8"
    )
    (reports / "LOGS" / "ci" / "github_actions_run.json").write_text(
        json.dumps(
            {
                "head_sha": "abc123",
                "conclusion": "success",
                "jobs": [{"name": "integration", "conclusion": "skipped"}],
                "real_auth_deployed": True,
                "auth_commit_sha": "auth123",
                "refresh_recovery_verified": True,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="CI job not successful"):
        validate_non_pytest_evidence(reports, expected_commit="abc123")

    # 11. Auth cloned without deployment
    (reports / "LOGS" / "ci" / "github_actions_run.json").write_text(
        json.dumps(
            {
                "head_sha": "abc123",
                "conclusion": "success",
                "jobs": [{"name": "test-and-build", "conclusion": "success"}],
                "real_auth_deployed": False,
                "auth_commit_sha": "auth123",
                "refresh_recovery_verified": True,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="real Auth deployment"):
        validate_non_pytest_evidence(reports, expected_commit="abc123")

    # 12. Unverified Refresh Recovery
    (reports / "LOGS" / "ci" / "github_actions_run.json").write_text(
        json.dumps(
            {
                "head_sha": "abc123",
                "conclusion": "success",
                "jobs": [{"name": "test-and-build", "conclusion": "success"}],
                "real_auth_deployed": True,
                "auth_commit_sha": "auth123",
                "refresh_recovery_verified": False,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Refresh Recovery"):
        validate_non_pytest_evidence(reports, expected_commit="abc123")

    # 13. Mismatched test_file vs node_id
    bad_file_row = good_row.replace(
        "| tests/unit/test_sample.py | tests/unit/test_sample.py::test_ok |",
        "| tests/unit/test_other.py | tests/unit/test_sample.py::test_ok |",
    )
    r13, rp13, j13 = _setup_fixture(tmp_path / "n13", junit_pass, bad_file_row)
    (r13 / "tests" / "unit" / "test_other.py").write_text(
        "def test_ok(): pass\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="!= node_id file"):
        validate_test_matrix(
            rp13 / "M_TEST.md",
            expected_registry=reg,
            repo_root=r13,
            reports_root=rp13,
            junit_results=j13,
            expected_commit="abc123",
        )
