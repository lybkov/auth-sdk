#!/usr/bin/env python3
"""Unified Local Quality Gate for Auth + lybkov-auth SDK (M6.3.2 FIX-06 / FIX-07)."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def _run(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
    log_path: Path | None = None,
    expect_fail: bool = False,
) -> None:
    print(f"[QG] ({cwd.name}) $ {' '.join(cmd)}", flush=True)
    proc = subprocess.run(  # noqa: S603
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(out, encoding="utf-8")
    if expect_fail:
        if proc.returncode == 0:
            raise RuntimeError(f"Expected non-zero exit for: {' '.join(cmd)}")
        return
    if proc.returncode != 0:
        tail = "\n".join(out.splitlines()[-40:])
        raise RuntimeError(f"Command failed (ec={proc.returncode}): {' '.join(cmd)}\n{tail}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--auth-root", type=Path, default=Path("/Users/andrey/Develop/auth"))
    parser.add_argument("--sdk-root", type=Path, default=Path("/Users/andrey/Develop/auth-sdk"))
    parser.add_argument("--auth-url", default="http://localhost:18100")
    parser.add_argument("--postgres-host", default="127.0.0.1")
    parser.add_argument("--postgres-port", default="55433")
    parser.add_argument("--redis-host", default="127.0.0.1")
    parser.add_argument("--redis-port", default="56379")
    parser.add_argument(
        "--secrets-dir", default=os.path.join(tempfile.gettempdir(), "auth-m631-secrets")
    )
    parser.add_argument(
        "--keys-dir", default=os.path.join(tempfile.gettempdir(), "auth-m631-keys")
    )
    args = parser.parse_args()

    auth_root: Path = args.auth_root.resolve()
    sdk_root: Path = args.sdk_root.resolve()
    backend_dir = auth_root / "backend"
    logs = sdk_root / "REPORTS" / "LOGS"
    junit_dir = logs / "junit"
    junit_dir.mkdir(parents=True, exist_ok=True)

    pg_pw = Path(args.secrets_dir, "postgres_password").read_text(encoding="utf-8").strip()
    redis_pw = Path(args.secrets_dir, "redis_password").read_text(encoding="utf-8").strip()
    pg_dsn = f"postgresql://auth:{pg_pw}@{args.postgres_host}:{args.postgres_port}/auth"
    redis_url = f"redis://:{redis_pw}@{args.redis_host}:{args.redis_port}/0"

    auth_env = dict(os.environ)
    auth_env.update(
        {
            "AUTH_RUN_DB_TESTS": "1",
            "AUTH_ENVIRONMENT": "production",
            "AUTH_PUBLIC_HOST": "auth.lybkov.ru",
            "AUTH_SECRETS_DIR": args.secrets_dir,
            "AUTH_POSTGRES_HOST": args.postgres_host,
            "AUTH_POSTGRES_PORT": args.postgres_port,
            "AUTH_POSTGRES_USER": "auth",
            "AUTH_POSTGRES_DB": "auth",
            "AUTH_REDIS_HOST": args.redis_host,
            "AUTH_REDIS_PORT": args.redis_port,
            "AUTH_OIDC_KEY_DIRECTORY": f"{args.keys_dir}/oidc",
            "AUTH_TOTP_KEYS_DIR": f"{args.keys_dir}/totp",
            "AUTH_PAT_KEYS_DIR": f"{args.keys_dir}/pat",
            "AUTH_REFRESH_RECOVERY_KEYS_DIR": f"{args.keys_dir}/rr",
        }
    )

    # 1. Auth static checks + Alembic + DB tests
    _run(
        [
            ".venv/bin/ruff",
            "check",
            "auth",
            "tests/test_m6_3_refresh_recovery.py",
            "tests/test_m6_3_1_refresh_recovery_security.py",
        ],
        cwd=backend_dir,
        log_path=logs / "auth" / "ruff.log",
    )
    _run([".venv/bin/mypy", "auth"], cwd=backend_dir, log_path=logs / "auth" / "mypy.log")
    _run(
        [
            "docker",
            "exec",
            "auth-m631-pg",
            "psql",
            "-U",
            "auth",
            "-d",
            "auth",
            "-c",
            "DROP SCHEMA public CASCADE; CREATE SCHEMA public;",
        ],
        cwd=sdk_root,
    )
    _run(
        [".venv/bin/alembic", "upgrade", "head"],
        cwd=backend_dir,
        env=auth_env,
        log_path=logs / "migration" / "alembic_upgrade.log",
    )
    _run(
        [".venv/bin/alembic", "check"],
        cwd=backend_dir,
        env=auth_env,
        log_path=logs / "migration" / "alembic_check.log",
    )
    _run(
        [
            ".venv/bin/pytest",
            "-q",
            "tests/test_m6_3_refresh_recovery.py",
            "tests/test_m6_3_1_refresh_recovery_security.py",
            f"--junitxml={junit_dir / 'auth_m63.xml'}",
        ],
        cwd=backend_dir,
        env=auth_env,
        log_path=logs / "auth" / "m63_tests.log",
    )
    _run(
        [
            ".venv/bin/pytest",
            "-q",
            "tests/test_m12_tokens.py",
            "tests/test_m15_security_hardening.py",
            "tests/test_m35_3_real_auth_concurrent_rotation.py",
            "tests/test_m35_4_real_auth_concurrency_and_crash.py",
            "tests/test_m35_2_rbac_migration.py",
        ],
        cwd=backend_dir,
        env=auth_env,
        log_path=logs / "auth" / "regression_tests.log",
    )
    _run(
        ["backend/.venv/bin/pytest", "-q", "tests/quality_gate/test_quality_gate.py"],
        cwd=auth_root,
        log_path=logs / "auth" / "quality_gate_tests.log",
    )
    _run(
        ["npm", "run", "lint"],
        cwd=auth_root / "frontend",
        log_path=logs / "auth" / "frontend_lint.log",
    )
    _run(
        ["npm", "run", "typecheck"],
        cwd=auth_root / "frontend",
        log_path=logs / "auth" / "frontend_tsc.log",
    )
    _run(
        ["npm", "run", "build"],
        cwd=auth_root / "frontend",
        log_path=logs / "auth" / "frontend_build.log",
    )
    _run(
        ["npx", "vitest", "run", "src/test/m34_access_and_m33_fixes.test.tsx"],
        cwd=auth_root / "frontend",
        log_path=logs / "auth" / "frontend_vitest.log",
    )
    _run(
        [".venv/bin/pytest", "tests/unit", "-q"],
        cwd=auth_root / "sdk" / "python",
        log_path=logs / "auth" / "orig_python_sdk.log",
    )
    _run(
        ["npm", "test", "--", "--run"],
        cwd=auth_root / "sdk" / "frontend",
        log_path=logs / "auth" / "frontend_sdk.log",
    )
    _run(
        [".venv/bin/pytest", "-q"],
        cwd=auth_root / "gateway",
        log_path=logs / "auth" / "gateway.log",
    )

    # 2. SDK static checks & unit tests
    _run(
        [".venv/bin/ruff", "check", "src", "tests", "examples", "scripts"],
        cwd=sdk_root,
        log_path=logs / "sdk" / "ruff.log",
    )
    _run(
        [".venv/bin/mypy", "--strict", "src/lybkov_auth"],
        cwd=sdk_root,
        log_path=logs / "sdk" / "mypy.log",
    )
    _run(
        [
            ".venv/bin/pytest",
            "tests/unit",
            "-ra",
            f"--junitxml={junit_dir / 'unit.xml'}",
        ],
        cwd=sdk_root,
        log_path=logs / "sdk" / "unit_tests.log",
    )

    # 3. FIX-04 negative check (missing env MUST exit non-zero under LYBKOV_REQUIRE_INTEGRATION=1)
    neg_env = dict(os.environ)
    for k in list(neg_env):
        if k.startswith("LYBKOV_TEST_") or k == "LYBKOV_REAL_AUTH_URL":
            neg_env.pop(k, None)
    neg_env["LYBKOV_REQUIRE_INTEGRATION"] = "1"
    _run(
        [".venv/bin/pytest", "tests/integration/test_m63_real_auth_integration.py", "-q"],
        cwd=sdk_root,
        env=neg_env,
        log_path=logs / "integration" / "negative_skip_check.log",
        expect_fail=True,
    )

    # 4. Automated real Auth provisioning + M6.3/M6.3.1/M5.1 integration suite
    env_file = Path(tempfile.gettempdir()) / "m632-qg-env.sh"
    dev_env = dict(auth_env)
    dev_env.update(
        {
            "AUTH_ENVIRONMENT": "development",
            "AUTH_PUBLIC_HOST": "localhost:18100",
            "AUTH_WEBAUTHN_DEV_ORIGIN": "http://localhost:18100",
            "AUTH_ENABLE_AUTO_APP_REGISTRATION": "true",
        }
    )
    _run(
        [
            "docker",
            "exec",
            "auth-m631-pg",
            "psql",
            "-U",
            "auth",
            "-d",
            "auth",
            "-c",
            "DROP SCHEMA public CASCADE; CREATE SCHEMA public;",
        ],
        cwd=sdk_root,
    )
    _run([".venv/bin/alembic", "upgrade", "head"], cwd=backend_dir, env=dev_env)
    _run(
        [
            ".venv/bin/python",
            "scripts/ci_setup_real_auth.py",
            "--auth-url",
            args.auth_url,
            "--auth-backend-dir",
            str(backend_dir),
            "--env-file",
            str(env_file),
            "--origin",
            args.auth_url,
        ],
        cwd=sdk_root,
        env=dev_env,
    )

    def _load_env(path: Path) -> dict[str, str]:
        import shlex

        out_env = dict(os.environ)
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("export "):
                k, v = line[7:].split("=", 1)
                out_env[k] = shlex.split(v)[0]
        out_env["LYBKOV_TEST_REDIS_URL"] = redis_url
        out_env["LYBKOV_TEST_POSTGRES_DSN"] = pg_dsn
        out_env["LYBKOV_ORIG_SDK_PATH"] = str(auth_root / "sdk" / "python")
        out_env["LYBKOV_REQUIRE_INTEGRATION"] = "1"
        return out_env

    int_env = _load_env(env_file)
    _run(
        [
            ".venv/bin/pytest",
            "tests/integration/test_m63_real_auth_integration.py",
            "tests/integration/test_m63_1_all_storages_and_adapters.py",
            "tests/integration/test_m51_multiprocess_and_crash.py",
            "-ra",
            f"--junitxml={junit_dir / 'integration.xml'}",
        ],
        cwd=sdk_root,
        env=int_env,
        log_path=logs / "integration" / "real_auth_integration.log",
    )

    # Re-provision fresh tokens for M6/M6.1/M4.1 suite
    _run(
        [
            "docker",
            "exec",
            "auth-m631-pg",
            "psql",
            "-U",
            "auth",
            "-d",
            "auth",
            "-c",
            "DROP SCHEMA public CASCADE; CREATE SCHEMA public;",
        ],
        cwd=sdk_root,
    )
    _run([".venv/bin/alembic", "upgrade", "head"], cwd=backend_dir, env=dev_env)
    _run(
        [
            ".venv/bin/python",
            "scripts/ci_setup_real_auth.py",
            "--auth-url",
            args.auth_url,
            "--auth-backend-dir",
            str(backend_dir),
            "--env-file",
            str(env_file),
            "--origin",
            args.auth_url,
        ],
        cwd=sdk_root,
        env=dev_env,
    )
    int_env2 = _load_env(env_file)
    _run(
        [
            ".venv/bin/pytest",
            "tests/integration/test_m61_real_auth_full.py",
            "tests/integration/test_m6_postgres_and_full_auth.py",
            "tests/integration/test_real_auth_m4_1.py",
            "-k",
            "not test_real_auth_m4_1_end_to_end",
            "-ra",
            f"--junitxml={junit_dir / 'm61_integration.xml'}",
        ],
        cwd=sdk_root,
        env=int_env2,
        log_path=logs / "integration" / "m61_integration.log",
    )
    env_file.unlink(missing_ok=True)

    # 5. Build & clean install checks (wheel, sdist, git+file, all extras)
    shutil.rmtree(sdk_root / "dist", ignore_errors=True)
    shutil.rmtree(sdk_root / "build", ignore_errors=True)
    _run([".venv/bin/python", "-m", "build"], cwd=sdk_root, log_path=logs / "build" / "build.log")

    tmp_v = Path(tempfile.mkdtemp(prefix="m632-install-"))
    try:
        whl = next((sdk_root / "dist").glob("*.whl"))
        sdist = next((sdk_root / "dist").glob("*.tar.gz"))
        for label, pkg in (
            ("core_wheel", str(whl)),
            ("core_sdist", str(sdist)),
            ("git_repo", f"git+file://{sdk_root}"),
            ("extra_all", f"{whl}[all]"),
        ):
            vdir = tmp_v / label
            _run(["uv", "venv", str(vdir)], cwd=sdk_root)
            _run(
                ["uv", "pip", "install", "--python", str(vdir / "bin" / "python"), pkg],
                cwd=sdk_root,
            )
            _run(
                [
                    str(vdir / "bin" / "python"),
                    "-c",
                    "import lybkov_auth; print('INSTALL_OK', lybkov_auth.__version__)",
                ],
                cwd=sdk_root,
                log_path=logs / "build" / f"install_{label}.log",
            )
    finally:
        shutil.rmtree(tmp_v, ignore_errors=True)

    print("LOCAL_QUALITY_GATE_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
