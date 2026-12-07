"""CLI behaviour and documented exit codes (CLI-02)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from safe_framework.cli.main import app
from safe_framework.engine.controller import Engine
from safe_framework.store.migrations import MIGRATIONS
from tests.conftest import BASE_CONFIG, deep_merge, write_config

runner = CliRunner()


def run(*args: str) -> Any:
    return runner.invoke(app, list(args), catch_exceptions=False)


def jrun(*args: str) -> tuple[int, Any]:
    r = run(*args, "--json")
    return r.exit_code, json.loads(r.stdout) if r.stdout.strip() else None


def test_version() -> None:
    r = run("--version")
    assert r.exit_code == 0 and r.stdout.startswith("safe ")
    code, data = jrun("version")
    assert code == 0 and data["product"] == "SAFE" and data["milestone"] == "M11"


def test_not_initialized_is_prerequisite_error(safe_env: dict[str, Path]) -> None:
    code, data = jrun("status")
    assert code == 5 and data["error"]["code"] == "not_initialized"


def test_init_and_target_commands(safe_env: dict[str, Path], fixture_repo: Path) -> None:
    code, data = jrun("init")
    assert code == 0 and data["migrations_applied"] == [m.version for m in MIGRATIONS]
    code, data = jrun("init")
    assert code == 0 and data["created"] == []
    assert run("target", "add", str(fixture_repo), "--name", "example-app").exit_code == 2  # no --attest
    code, data = jrun("target", "add", str(fixture_repo), "--name", "example-app", "--attest")
    assert code == 0 and data["name"] == "example-app"
    code, data = jrun("target", "list")
    assert [t["name"] for t in data["targets"]] == ["example-app"]
    assert run("target", "show", "missing").exit_code == 3
    assert run("target", "add", str(fixture_repo), "--name", "dup", "--attest").exit_code == 6
    code, _ = jrun("target", "remove", "example-app")
    assert code == 0


def test_assess_exit_codes(engine: Engine, target: str) -> None:
    code, data = jrun("assess", target)
    assert code == 5 and data["error"]["code"] == "capability_unavailable"
    assert run("assess", target, "--simulate", "--depth", "extreme").exit_code == 2
    assert run("assess", "no-such-target", "--simulate").exit_code == 3
    code, data = jrun("assess", target, "--simulate", "--wait", "--timeout", "60")
    assert code == 0 and data["state"] == "COMPLETED_WITH_LIMITATIONS" and data["simulated"] is True
    aid = data["assessment_id"]
    code, _ = jrun("assess", target, "--simulate", "--wait", "--strict", "--idempotency-key", "strict-1")
    assert code == 8
    code, data = jrun("resume", aid)
    assert code == 6
    code, data = jrun("stop", aid)
    assert code == 6
    assert run("status", "asm_00000000000000000000").exit_code == 3
    code, data = jrun("status", aid)
    assert code == 0 and data["security_verdict"] == "NOT_ASSESSED"
    r = run("status", aid)
    assert "SIMULATED" in r.stdout and "counted work, not an estimate" in r.stdout
    r = run("logs", aid, "--json", "--limit", "5")
    lines = [json.loads(x) for x in r.stdout.splitlines()]
    assert len(lines) == 5 and lines[0]["type"] == "state"
    code, data = jrun("status")
    assert code == 0 and len(data["assessments"]) == 2


def test_failed_assessment_exit_7(engine: Engine, target: str) -> None:
    write_config(deep_merge(BASE_CONFIG, {"simulation": {"faults": {"secrets/u01": "fail"}}}))
    code, data = jrun("assess", target, "--simulate", "--wait", "--timeout", "60")
    assert code == 7 and data["state"] == "FAILED"
    code, _ = jrun("resume", data["assessment_id"])
    assert code == 6  # FAILED needs --retry-failed


def test_stop_and_resume_via_cli(engine: Engine, target: str) -> None:
    write_config(deep_merge(BASE_CONFIG, {"simulation": {"work_unit_seconds": 30}}))
    code, data = jrun("assess", target, "--simulate")
    aid = data["assessment_id"]
    assert run("stop", aid, "--force").exit_code == 2  # needs --confirm-force
    code, data = jrun("stop", aid, "--grace", "2")
    assert code == 0 and data["state"] == "STOPPED"
    code, data = jrun("resume", aid)
    assert code == 0 and data["run_epoch"] == 2
    code, data = jrun("stop", aid, "--force", "--confirm-force")
    assert code == 0 and data["state"] == "STOPPED"


def test_doctor_json(engine: Engine) -> None:
    code, data = jrun("doctor")
    names = {c["name"] for c in data["checks"]}
    assert {"python", "sqlite", "process_inspection", "git", "disk_space", "paid_model_usage"} <= names
    assert code in (0, 5)
    assert next(c for c in data["checks"] if c["name"] == "paid_model_usage")["detail"].startswith("not authorized")
    claude = next(c for c in data["checks"] if c["name"] == "model:claude_code_cli")
    assert "not executed" in claude["detail"]
    # the doctor reports provider availability like `safe ai providers`, and SAFE's own pinned tools (not PATH)
    assert next(c for c in data["checks"] if c["name"] == "ai_provider:manual")["status"] == "ok"
    assert {"scanner:gitleaks", "scanner:semgrep", "scanner_data:osv-db"} <= names
    assert not any("M1" in c["detail"] or "M3" in c["detail"] or "M4" in c["detail"] for c in data["checks"])


def test_foreground_assessment_subprocess(engine: Engine, target: str) -> None:
    r = subprocess.run(
        [sys.executable, "-m", "safe_framework.cli.main", "assess", target, "--simulate", "--foreground", "--json"],
        capture_output=True,
        text=True,
        timeout=120,
        env=os.environ.copy(),
        check=False,
    )
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["state"] == "COMPLETED_WITH_LIMITATIONS"


@pytest.mark.slow
@pytest.mark.skipif(
    __import__("sys").platform != "darwin",
    reason="self-test creates its private home under the system temp directory, which Linux /tmp ownership "
    "rules refuse (Linux is not a supported platform yet; tracked in known-limitations)",
)
def test_self_test_smoke(safe_env: dict[str, Path]) -> None:
    code, data = jrun("self-test")
    # report the failing checks themselves (pytest truncates the whole document on hosted CI)
    assert code == 0, [c for c in data.get("checks", []) if not c.get("passed")] or data
    assert data["passed"] is True and {c["name"] for c in data["checks"]} >= {
        "lifecycle",
        "idempotent_create",
        "stop_resume_determinism",
        "snapshot_containment",
        "api_gateway",
    }
    assert "no security detection" in data["note"]
    assert run("self-test", "--suite", "full").exit_code == 2
