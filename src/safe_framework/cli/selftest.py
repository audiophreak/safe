"""``safe self-test --suite smoke``: engine validation in a disposable SAFE home.

Creates a temporary private SAFE home and a synthetic Git fixture (no real targets, no network,
no model providers), then checks lifecycle, stop/resume determinism, snapshot containment and the
API gateway. Measures engine behaviour only — not security detection.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from safe_framework.fsutil import make_owned_tempdir, remove_owned_tree


def _require(condition: object, message: object) -> None:
    if not condition:
        raise AssertionError(str(message))


QUICK_SIM = """schema_version: 1
storage:
  assessment_quota_bytes: 52428800
  free_space_reserve_bytes: 0
  preflight_free_multiplier: 1.0
simulation:
  work_units_per_phase: 2
  work_unit_seconds: 0.6
"""


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=SAFE self-test",
            "-c",
            "user.email=self-test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        check=True,
        capture_output=True,
        stdin=subprocess.DEVNULL,
    )


def make_fixture_repo(path: Path) -> Path:
    path.mkdir(mode=0o700)
    subprocess.run(["git", "init", "-q", str(path)], check=True, capture_output=True)
    (path / "app.py").write_text("def handler(x):\n    return x\n")
    (path / "README.md").write_text("Synthetic SAFE self-test fixture.\n")
    os.symlink("/etc/hosts", path / "escape-link")  # must be recorded, never followed
    _git(path, "add", "-A")
    _git(path, "commit", "-qm", "fixture")
    return path


def run_self_test(*, keep: bool = False) -> dict[str, Any]:
    from safe_framework.engine import controller
    from safe_framework.policy.targets import register_target

    started = time.monotonic()
    parent = Path(tempfile.gettempdir())
    home = make_owned_tempdir(parent, "safe-selftest-")
    checks: list[dict[str, Any]] = []

    def check(name: str, fn: Callable[[], str]) -> None:
        try:
            checks.append({"name": name, "passed": True, "detail": fn()})
        except Exception as exc:  # noqa: BLE001 - every failure is reported, none hidden
            checks.append({"name": name, "passed": False, "detail": f"{exc.__class__.__name__}: {exc}"})

    try:
        eng, _ = controller.initialize(home / "state", home / "evidence")
        (eng.layout.config_file).write_text(QUICK_SIM)
        eng = controller.open_engine(home / "state", home / "evidence")
        repo = make_fixture_repo(home / "fixture")
        conn = eng.conn()
        register_target(conn, eng.layout, str(repo), "selftest-fixture", attested=True)
        conn.close()
        results: dict[str, str] = {}

        def wait_final(aid: str, limit: float = 90) -> dict[str, Any]:
            deadline = time.monotonic() + limit
            while time.monotonic() < deadline:
                st = controller.get_status(eng, aid)
                if st["state"] in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS", "FAILED", "INTERRUPTED", "STOPPED"):
                    return st
                time.sleep(0.25)
            raise TimeoutError(f"assessment {aid} did not finish")

        def lifecycle() -> str:
            row, _ = controller.create_assessment(
                eng, "selftest-fixture", "quick", simulate=True, idempotency_key="selftest-a"
            )
            controller.start_assessment(eng, row["id"])
            st = wait_final(row["id"])
            _require(st["state"] == "COMPLETED_WITH_LIMITATIONS", st["state"])
            _require(st["outcome"]["security_verdict"] == "NOT_ASSESSED", "check failed")
            _require(st["cleanup_status"] == "verified", "check failed")
            results["a"] = st["outcome"]["results_sha256"]
            return f"quick simulated assessment completed with limitations ({st['work_units']['completed']} units)"

        def idempotent() -> str:
            _row, created = controller.create_assessment(
                eng, "selftest-fixture", "quick", simulate=True, idempotency_key="selftest-a"
            )
            _require(not created, "check failed")
            return "duplicate create returned the existing assessment"

        def stop_resume() -> str:
            row, _ = controller.create_assessment(
                eng, "selftest-fixture", "quick", simulate=True, idempotency_key="selftest-b"
            )
            aid = row["id"]
            controller.start_assessment(eng, aid)
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if controller.get_status(eng, aid)["work_units"]["completed"] >= 3:
                    break
                time.sleep(0.1)
            st = controller.stop_assessment(eng, aid, grace=5)
            _require(st["state"] == "STOPPED", st["state"])
            controller.resume_assessment(eng, aid)
            st = wait_final(aid)
            _require(st["state"] == "COMPLETED_WITH_LIMITATIONS", st["state"])
            _require(st["outcome"]["results_sha256"] == results["a"], "resumed results differ")
            return "stopped, resumed and reproduced identical results"

        def containment() -> str:
            st = controller.list_assessments(eng)[0]
            snap = eng.layout.assessment_dir(st["id"]) / "snapshot"
            _require(not (snap / "escape-link").exists() and not os.path.islink(snap / "escape-link"), "check failed")
            return "symlink in the target was recorded, not created or followed"

        def gateway() -> str:
            import warnings

            with warnings.catch_warnings():
                warnings.simplefilter("ignore")  # starlette deprecation notice for httpx-based TestClient
                from starlette.testclient import TestClient

            from safe_framework.service.app import create_app
            from safe_framework.service.security import GatewaySettings

            settings = GatewaySettings(
                port=48765,
                max_request_bytes=65536,
                mutations_per_minute=60,
                session_idle_hours=1,
                cli_token_sha256="0" * 64,
            )
            client = TestClient(create_app(eng, settings), base_url="http://127.0.0.1:48765")
            _require(client.get("/api/v1/health").status_code == 200, "check failed")
            _require(
                client.get("/api/v1/health", headers={"host": "evil.example:48765"}).status_code == 421, "host check"
            )
            _require(client.get("/api/v1/assessments").status_code == 401, "check failed")
            _require(
                client.post("/api/v1/assessments", json={}, headers={"origin": "http://evil.example"}).status_code
                == 403,
                "check failed",
            )
            _require(client.options("/api/v1/assessments").status_code == 403, "check failed")
            return "foreign Host 421, no session 401, foreign Origin 403, CORS preflight 403"

        for name, fn in (
            ("lifecycle", lifecycle),
            ("idempotent_create", idempotent),
            ("stop_resume_determinism", stop_resume),
            ("snapshot_containment", containment),
            ("api_gateway", gateway),
        ):
            check(name, fn)
    finally:
        if not keep:
            try:
                remove_owned_tree(home, allowed_parent=parent)
            except Exception as exc:  # noqa: BLE001
                checks.append({"name": "cleanup", "passed": False, "detail": f"temporary home not removed: {exc}"})
    passed = bool(checks) and all(c["passed"] for c in checks)
    return {
        "suite": "smoke",
        "passed": passed,
        "checks": checks,
        "duration_s": round(time.monotonic() - started, 1),
        "kept_home": str(home) if keep else None,
        "note": (
            "engine validation only; no security detection capability is measured "
            "(scanner detection is measured by the M3 fixture tests, not by the self-test)"
        ),
    }
