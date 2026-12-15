"""Strict evidence validator for M5/M5.1/M6/M6.1 test and acceptance matrices."""

from __future__ import annotations

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

_PLACEHOLDER_RE = re.compile(r"(?:\bTBD\b|\bTODO\b|adapter scenario [A-Z]+\d+|Criterion \d{2})")


def load_junit_results(junit_paths: list[Path]) -> dict[str, str]:
    """Return mapping nodeid ('file::test_name' or 'classname.name') -> 'PASS'|'FAIL'|'SKIP'."""
    results: dict[str, str] = {}
    for path in junit_paths:
        if not path.is_file():
            raise ValueError(f"Missing JUnit XML: {path}")
        tree = ET.parse(path)  # noqa: S314
        for tc in tree.getroot().iter("testcase"):
            classname = tc.attrib.get("classname", "")
            name = tc.attrib.get("name", "")
            if tc.find("failure") is not None or tc.find("error") is not None:
                status = "FAIL"
            elif tc.find("skipped") is not None:
                status = "SKIP"
            else:
                status = "PASS"
            # Support matching by classname.name and file::name
            full_dot = f"{classname}.{name}" if classname else name
            results[full_dot] = status
            if classname:
                file_part = classname.replace(".", "/") + ".py"
                results[f"{file_part}::{name}"] = status
    return results


def validate_test_matrix(
    matrix_path: Path,
    *,
    expected_ids: list[str],
    repo_root: Path,
    reports_root: Path,
    junit_results: dict[str, str],
    expected_commit: str,
) -> list[str]:
    if not matrix_path.is_file():
        raise ValueError(f"Missing matrix file: {matrix_path}")
    lines = matrix_path.read_text(encoding="utf-8").splitlines()
    rows = [
        ln
        for ln in lines
        if ln.startswith("| ") and not ln.startswith("| ID ") and not ln.startswith("|---")
    ]
    seen_ids: list[str] = []
    for row in rows:
        cols = [c.strip().strip("`") for c in row.split("|")[1:-1]]
        if len(cols) < 11:
            raise ValueError(f"{matrix_path.name}: expected >=11 columns, got {len(cols)}: {row}")
        (
            row_id,
            req,
            test_file,
            node_id,
            _cmd,
            _env,
            _exp,
            _act,
            evidence,
            commit,
            status,
        ) = cols[:11]

        if _PLACEHOLDER_RE.search(req):
            raise ValueError(f"{matrix_path.name}: placeholder text in requirement for {row_id}")
        seen_ids.append(row_id)

        if not (repo_root / test_file).is_file():
            raise ValueError(f"{matrix_path.name} ({row_id}): missing test file {test_file}")

        ev_path = (
            reports_root / evidence
            if (reports_root / evidence).is_file()
            else repo_root / evidence
        )
        if not ev_path.is_file():
            raise ValueError(f"{matrix_path.name} ({row_id}): missing evidence file {evidence}")

        if commit != expected_commit:
            raise ValueError(
                f"{matrix_path.name} ({row_id}): commit mismatch {commit!r} != {expected_commit!r}"
            )

        if node_id not in junit_results:
            raise ValueError(
                f"{matrix_path.name} ({row_id}): test node ID not found in JUnit XML: {node_id}"
            )
        junit_status = junit_results[node_id]
        if status == "PASS" and junit_status != "PASS":
            raise ValueError(
                f"{matrix_path.name} ({row_id}): fake PASS; JUnit status is {junit_status}"
            )

    if len(seen_ids) != len(set(seen_ids)):
        raise ValueError(f"{matrix_path.name}: duplicate IDs found")
    if set(seen_ids) != set(expected_ids):
        missing = sorted(set(expected_ids) - set(seen_ids))
        extra = sorted(set(seen_ids) - set(expected_ids))
        raise ValueError(f"{matrix_path.name}: ID mismatch missing={missing} extra={extra}")
    return seen_ids


def validate_acceptance_matrix(matrix_path: Path, *, expected_count: int) -> list[str]:
    if not matrix_path.is_file():
        raise ValueError(f"Missing acceptance matrix: {matrix_path}")
    lines = matrix_path.read_text(encoding="utf-8").splitlines()
    rows = [
        ln
        for ln in lines
        if ln.startswith("| ") and not ln.startswith("| ID ") and not ln.startswith("|---")
    ]
    ids = [r.split("|")[1].strip().strip("`") for r in rows]
    verdicts = [r.split("|")[-2].strip().strip("`") for r in rows]
    if len(rows) != expected_count or len(set(ids)) != expected_count:
        raise ValueError(
            f"{matrix_path.name}: expected {expected_count} unique rows, got {len(rows)}"
        )
    if not all(v == "PASS" for v in verdicts):
        raise ValueError(f"{matrix_path.name}: not all verdicts are PASS")
    return ids


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--reports-dir", type=Path, default=Path("REPORTS"))
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()

    junit = load_junit_results(
        [
            args.reports_dir / "LOGS" / "junit" / "unit.xml",
            args.reports_dir / "LOGS" / "junit" / "integration.xml",
        ]
    )
    validate_test_matrix(
        args.reports_dir / "M5_TEST_MATRIX.md",
        expected_ids=[f"T{n:02d}" for n in range(1, 66)],
        repo_root=args.repo_root,
        reports_root=args.reports_dir,
        junit_results=junit,
        expected_commit=args.commit,
    )
    validate_test_matrix(
        args.reports_dir / "M5_1_REGRESSION_MATRIX.md",
        expected_ids=[f"R{n:02d}" for n in range(1, 39)],
        repo_root=args.repo_root,
        reports_root=args.reports_dir,
        junit_results=junit,
        expected_commit=args.commit,
    )
    m6_ids = (
        [f"F{n:02d}" for n in range(1, 21)]
        + [f"D{n:02d}" for n in range(1, 21)]
        + [f"DR{n:02d}" for n in range(1, 16)]
        + [f"S{n:02d}" for n in range(1, 21)]
        + [f"B{n:02d}" for n in range(1, 11)]
        + [f"I{n:02d}" for n in range(1, 6)]
    )
    validate_test_matrix(
        args.reports_dir / "M6_TEST_MATRIX.md",
        expected_ids=m6_ids,
        repo_root=args.repo_root,
        reports_root=args.reports_dir,
        junit_results=junit,
        expected_commit=args.commit,
    )
    m61_ids = (
        [f"N{n:02d}" for n in range(1, 13)]
        + [f"PRE-{n:02d}" for n in range(1, 7)]
        + ["WS01", "SSE01"]
    )
    validate_test_matrix(
        args.reports_dir / "M6_1_TEST_MATRIX.md",
        expected_ids=m61_ids,
        repo_root=args.repo_root,
        reports_root=args.reports_dir,
        junit_results=junit,
        expected_commit=args.commit,
    )
    validate_acceptance_matrix(args.reports_dir / "M5_ACCEPTANCE_MATRIX.md", expected_count=34)
    validate_acceptance_matrix(args.reports_dir / "M5_1_ACCEPTANCE_MATRIX.md", expected_count=20)
    validate_acceptance_matrix(args.reports_dir / "M6_ACCEPTANCE_MATRIX.md", expected_count=30)
    validate_acceptance_matrix(args.reports_dir / "M6_1_ACCEPTANCE_MATRIX.md", expected_count=34)
    print("REPORT_VALIDATION_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
