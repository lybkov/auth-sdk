"""Strict evidence validator for M5/M5.1/M6/M6.1/M6.2 matrices and non-pytest artifacts."""

from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

_PLACEHOLDER_RE = re.compile(
    r"(?:\bTBD\b|\bTODO\b|adapter scenario [A-Z]+\d+|Критерий приёмки (?:M|A|AC))"
)


def load_junit_results(junit_paths: list[Path]) -> dict[str, tuple[str, str]]:
    """Return mapping nodeid -> ('PASS'|'FAIL'|'SKIP', source_xml_name)."""
    results: dict[str, tuple[str, str]] = {}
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
            full_dot = f"{classname}.{name}" if classname else name
            results[full_dot] = (status, path.name)
            if classname:
                file_part = classname.replace(".", "/") + ".py"
                results[f"{file_part}::{name}"] = (status, path.name)
    return results


def validate_test_matrix(
    matrix_path: Path,
    *,
    expected_registry: dict[str, str],
    repo_root: Path,
    reports_root: Path,
    junit_results: dict[str, tuple[str, str]],
    expected_commit: str,
    auth_backend_root: Path | None = None,
    auth_commit: str | None = None,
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
            raise ValueError(f"{matrix_path.name}: expected >=11 columns, got {len(cols)}")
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
            raise ValueError(f"{matrix_path.name} ({row_id}): placeholder text in requirement")
        if row_id not in expected_registry:
            raise ValueError(f"{matrix_path.name}: unexpected ID {row_id!r}")
        if req != expected_registry[row_id]:
            raise ValueError(
                f"{matrix_path.name} ({row_id}): wrong requirement name "
                f"{req!r} != {expected_registry[row_id]!r}"
            )
        seen_ids.append(row_id)

        in_sdk = (repo_root / test_file).is_file()
        in_auth = auth_backend_root is not None and (auth_backend_root / test_file).is_file()
        if not in_sdk and not in_auth:
            raise ValueError(f"{matrix_path.name} ({row_id}): missing test file {test_file}")

        ev_path = (
            reports_root / evidence
            if (reports_root / evidence).is_file()
            else repo_root / evidence
        )
        if not ev_path.is_file():
            raise ValueError(f"{matrix_path.name} ({row_id}): missing evidence file {evidence}")

        valid_commits = {expected_commit}
        if auth_commit:
            valid_commits.add(auth_commit)
        if commit not in valid_commits:
            raise ValueError(
                f"{matrix_path.name} ({row_id}): commit mismatch {commit!r} != {expected_commit!r}"
            )

        if "::" in node_id and node_id.split("::", 1)[0] != test_file:
            raise ValueError(
                f"{matrix_path.name} ({row_id}): {test_file!r} != {node_id!r}"
            )
        if node_id not in junit_results:
            raise ValueError(
                f"{matrix_path.name} ({row_id}): test node ID not found in JUnit XML: {node_id}"
            )
        junit_status, xml_source = junit_results[node_id]
        if xml_source == "unit.xml" and "integration" in ev_path.name:
            raise ValueError(
                f"{matrix_path.name} ({row_id}): evidence mismatch ({evidence} for unit test)"
            )
        if xml_source == "integration.xml" and "unit" in ev_path.name:
            raise ValueError(
                f"{matrix_path.name} ({row_id}): evidence mismatch ({evidence} for integration)"
            )
        if status == "SUPERSEDED":
            if "M6.3.2" not in _act and "M6.3.2" not in evidence:
                raise ValueError(
                    f"{matrix_path.name} ({row_id}): SUPERSEDED requires M6.3.2 basis"
                )
            continue
        if status != "PASS":
            raise ValueError(f"{matrix_path.name} ({row_id}): status is {status!r}, not PASS")
        if junit_status != "PASS":
            raise ValueError(
                f"{matrix_path.name} ({row_id}): fake PASS; JUnit status is {junit_status}"
            )

    if len(seen_ids) != len(set(seen_ids)):
        raise ValueError(f"{matrix_path.name}: duplicate IDs found")
    if set(seen_ids) != set(expected_registry):
        missing = sorted(set(expected_registry) - set(seen_ids))
        raise ValueError(f"{matrix_path.name}: missing IDs {missing}")
    return seen_ids


def validate_acceptance_matrix(
    matrix_path: Path, *, expected_registry: dict[str, str]
) -> list[str]:
    if not matrix_path.is_file():
        raise ValueError(f"Missing acceptance matrix: {matrix_path}")
    lines = matrix_path.read_text(encoding="utf-8").splitlines()
    rows = [
        ln
        for ln in lines
        if ln.startswith("| ") and not ln.startswith("| ID ") and not ln.startswith("|---")
    ]
    seen: list[str] = []
    for row in rows:
        cols = [c.strip().strip("`") for c in row.split("|")[1:-1]]
        if len(cols) < 4:
            raise ValueError(f"{matrix_path.name}: expected >=4 columns, got {len(cols)}")
        rid, crit, ev, verdict = cols[0], cols[1], cols[2], cols[-1]
        if not ev:
            raise ValueError(f"{matrix_path.name} ({rid}): empty evidence field")
        if _PLACEHOLDER_RE.search(crit):
            raise ValueError(f"{matrix_path.name} ({rid}): placeholder acceptance criterion")
        if rid in expected_registry and crit != expected_registry[rid]:
            raise ValueError(
                f"{matrix_path.name} ({rid}): criterion text mismatch {crit!r}"
            )
        if verdict == "SUPERSEDED":
            if "M6.3.2" not in ev:
                raise ValueError(
                    f"{matrix_path.name} ({rid}): SUPERSEDED requires M6.3.2 basis in evidence"
                )
            seen.append(rid)
            continue
        if verdict != "PASS":
            raise ValueError(f"{matrix_path.name} ({rid}): verdict is {verdict!r}, not PASS")
        seen.append(rid)
    if len(seen) != len(expected_registry) or set(seen) != set(expected_registry):
        raise ValueError(f"{matrix_path.name}: IDs mismatch vs expected {len(expected_registry)}")
    return seen


def validate_non_pytest_evidence(reports_root: Path, *, expected_commit: str) -> None:
    gitleaks_log = reports_root / "LOGS" / "gitleaks" / "gitleaks.log"
    if not gitleaks_log.is_file():
        raise ValueError("Missing official gitleaks log: LOGS/gitleaks/gitleaks.log")
    gl_text = gitleaks_log.read_text(encoding="utf-8", errors="replace")
    if "no leaks found" not in gl_text or "command not found" in gl_text:
        raise ValueError("Gitleaks log does not confirm a clean official gitleaks run")

    sdk_qg = reports_root / "SDK_QUALITY_GATE.json"
    if not sdk_qg.is_file():
        raise ValueError("Missing SDK_QUALITY_GATE.json")
    qg_data = json.loads(sdk_qg.read_text(encoding="utf-8"))
    if qg_data.get("commit") != expected_commit:
        raise ValueError(
            f"SDK_QUALITY_GATE commit {qg_data.get('commit')!r} != expected {expected_commit!r}"
        )
    if qg_data.get("source_quality_gate") != "PASS":
        raise ValueError(f"SDK_QUALITY_GATE is not PASS: {qg_data.get('source_quality_gate')!r}")
    if qg_data.get("local_integration_verified") is not True:
        raise ValueError("SDK_QUALITY_GATE does not confirm local real Auth integration")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--reports-dir", type=Path, default=Path("REPORTS"))
    parser.add_argument("--registry", type=Path, default=None)
    parser.add_argument("--commit", required=True)
    parser.add_argument(
        "--auth-backend-dir", type=Path, default=Path("/Users/andrey/Develop/auth/backend")
    )
    parser.add_argument("--auth-commit", default="c4e78590b278c077901f052bf80a054ee83fa65d")
    args = parser.parse_args()

    reg_path = args.registry or (args.repo_root / "scripts" / "requirements_registry.json")
    registry = json.loads(reg_path.read_text(encoding="utf-8"))

    junit_paths = [
        args.reports_dir / "LOGS" / "junit" / "unit.xml",
        args.reports_dir / "LOGS" / "junit" / "integration.xml",
    ]
    for extra_xml in ("m61_integration.xml", "auth_m63.xml"):
        p_xml = args.reports_dir / "LOGS" / "junit" / extra_xml
        if p_xml.is_file():
            junit_paths.append(p_xml)
    junit = load_junit_results(junit_paths)
    for fname, reg_key in (
        ("M5_TEST_MATRIX.md", "m5_tests"),
        ("M5_1_REGRESSION_MATRIX.md", "m5_1_tests"),
        ("M6_TEST_MATRIX.md", "m6_tests"),
        ("M6_1_TEST_MATRIX.md", "m6_1_tests"),
        ("M6_3_TEST_MATRIX.md", "m6_3_tests"),
        ("M6_3_1_TEST_MATRIX.md", "m6_3_1_tests"),
    ):
        if reg_key not in registry:
            continue
        mat_p = (
            args.reports_dir / "MATRICES" / fname
            if (args.reports_dir / "MATRICES" / fname).is_file()
            else args.reports_dir / fname
        )
        validate_test_matrix(
            mat_p,
            expected_registry=registry[reg_key],
            repo_root=args.repo_root,
            reports_root=args.reports_dir,
            junit_results=junit,
            expected_commit=args.commit,
            auth_backend_root=args.auth_backend_dir if args.auth_backend_dir.is_dir() else None,
            auth_commit=args.auth_commit,
        )

    for fname, reg_key in (
        ("M5_ACCEPTANCE_MATRIX.md", "m5_acceptance"),
        ("M5_1_ACCEPTANCE_MATRIX.md", "m5_1_acceptance"),
        ("M6_ACCEPTANCE_MATRIX.md", "m6_acceptance"),
        ("M6_1_ACCEPTANCE_MATRIX.md", "m6_1_acceptance"),
        ("M6_3_ACCEPTANCE_MATRIX.md", "m6_3_acceptance"),
        ("M6_3_1_ACCEPTANCE_MATRIX.md", "m6_3_1_acceptance"),
        ("M6_3_2_ACCEPTANCE_MATRIX.md", "m6_3_2_acceptance"),
    ):
        if reg_key not in registry:
            continue
        acc_p = (
            args.reports_dir / "MATRICES" / fname
            if (args.reports_dir / "MATRICES" / fname).is_file()
            else args.reports_dir / fname
        )
        validate_acceptance_matrix(
            acc_p, expected_registry=registry[reg_key]
        )

    validate_non_pytest_evidence(args.reports_dir, expected_commit=args.commit)
    print("REPORT_VALIDATION_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
