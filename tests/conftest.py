"""Shared fixtures: disposable SAFE homes, synthetic Git targets and engine helpers.

Everything runs in pytest temporary directories (kept only for failed runs); no real targets,
no network and no model providers are used.
"""

from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.policy.targets import register_target
from safe_framework.store import repo

BASE_CONFIG: dict[str, Any] = {
    "schema_version": 1,
    "storage": {
        "assessment_quota_bytes": 20 * 1024 * 1024,
        "preflight_free_multiplier": 1.0,
        "free_space_reserve_bytes": 0,
        "max_worker_output_bytes": 65536,
    },
    "supervision": {
        "heartbeat_interval_seconds": 0.2,
        "stale_heartbeat_seconds": 5,
        "grace_seconds": 5,
        "term_grace_seconds": 2,
        "retry_backoff_seconds": 0.05,
        "runner_spawn_grace_seconds": 5,
        "disk_wait_poll_seconds": 0.05,
    },
    "simulation": {"work_units_per_phase": 2, "work_unit_seconds": 0.05, "worker_children": 1},
}


def deep_merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in over.items():
        out[k] = deep_merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def git(repo_path: Path, *args: str) -> str:
    res = subprocess.run(
        [
            "git",
            "-C",
            str(repo_path),
            "-c",
            "user.name=SAFE test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return res.stdout


def make_repo(path: Path, files: dict[str, str] | None = None) -> Path:
    path.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True, capture_output=True)
    for rel, content in (files or {"app.py": "print('hello')\n", "README.md": "synthetic fixture\n"}).items():
        f = path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(content)
    git(path, "add", "-A")
    git(path, "commit", "-qm", "fixture")
    return path


@pytest.fixture
def safe_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    state = tmp_path / "state"
    evidence = tmp_path / "evidence"
    monkeypatch.setenv("SAFE_STATE_DIR", str(state))
    monkeypatch.setenv("SAFE_EVIDENCE_DIR", str(evidence))
    return {"state": state, "evidence": evidence, "root": tmp_path}


ConfigWriter = Callable[..., Engine]


@pytest.fixture
def engine(safe_env: dict[str, Path]) -> Engine:
    controller.initialize()
    write_config(BASE_CONFIG)
    return controller.open_engine()


def write_config(cfg: dict[str, Any]) -> None:
    path = Path(os.environ["SAFE_STATE_DIR"]) / "config.yaml"
    path.write_text(yaml.safe_dump(cfg))
    path.chmod(0o600)


@pytest.fixture
def configure(engine: Engine) -> ConfigWriter:
    """Rewrite the configuration with overrides and return a fresh engine."""

    def _configure(**overrides: Any) -> Engine:
        write_config(deep_merge(BASE_CONFIG, overrides))
        return controller.open_engine()

    return _configure


@pytest.fixture
def fixture_repo(tmp_path: Path) -> Path:
    return make_repo(tmp_path / "targets" / "example-app")


@pytest.fixture
def target(engine: Engine, fixture_repo: Path) -> str:
    conn = engine.conn()
    try:
        register_target(conn, engine.layout, str(fixture_repo), "example-app", attested=True)
    finally:
        conn.close()
    return "example-app"


FINAL = {"COMPLETED", "COMPLETED_WITH_LIMITATIONS", "FAILED", "INTERRUPTED", "STOPPED"}


def wait_for(predicate: Callable[[], bool], timeout: float = 30.0, interval: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def wait_final(engine: Engine, aid: str, timeout: float = 60.0) -> dict[str, Any]:
    st: dict[str, Any] = {}

    def done() -> bool:
        nonlocal st
        st = controller.get_status(engine, aid)
        return st["state"] in FINAL

    assert wait_for(done, timeout, 0.1), f"assessment did not reach a final state: {st.get('state')}"
    return st


def start(engine: Engine, target_name: str, depth: str = "quick", key: str | None = None) -> str:
    row, _ = controller.create_assessment(engine, target_name, depth, simulate=True, idempotency_key=key)
    controller.start_assessment(engine, row["id"])
    return str(row["id"])


def events(engine: Engine, aid: str, type_: str | None = None) -> list[dict[str, Any]]:
    conn = engine.conn()
    try:
        evs = repo.list_events(conn, aid, after=0, limit=5000)
    finally:
        conn.close()
    return [e for e in evs if type_ is None or e["type"] == type_]


def live_owned(engine: Engine, aid: str) -> list[int]:
    """PIDs of owned workers/descendants whose identity still validates as alive."""
    from safe_framework.supervision import identity

    conn = engine.conn()
    try:
        rows = conn.execute(
            "SELECT * FROM owned_processes WHERE assessment_id=? AND kind != 'runner'", (aid,)
        ).fetchall()
    finally:
        conn.close()
    out = []
    for r in rows:
        ident = identity.from_row(r)
        if ident is None:
            continue
        alive = identity.is_alive(ident) if r["kind"] == "worker" else identity.process_alive(ident)
        if alive:
            out.append(ident.pid)
    return out


@pytest.fixture
def stage_c_current_prompts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Run Stage C machinery (reused by Stage D) with the current prompt versions. The real Stage C manifest stays
    frozen at the prompts it was authorized with and refuses to run with later ones (ADR-0046)."""
    from tools import m8_stage_c

    from safe_framework.ai.prompts import PROMPTS

    monkeypatch.setattr(m8_stage_c, "STAGE_C_PROMPTS", {ph: p.ref for ph, p in PROMPTS.items()})
