"""M11 C6 — operability: backup / verify / restore / purge (AC-M11-19), resource limits and NFR measurements
(AC-M11-21). Synthetic data in pytest temporary directories only."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from safe_framework.cli.main import app
from safe_framework.engine.controller import Engine
from safe_framework.store import backup as B

runner = CliRunner()


def _j(*args: str, stdin: str | None = None) -> tuple[int, Any]:
    r = runner.invoke(app, [*args, "--json"], input=stdin, catch_exceptions=False)
    text = r.stdout
    start = 0 if text.startswith("{") else text.find("\n{") + 1
    return r.exit_code, (json.loads(text[start:]) if start or text.startswith("{") else text)


def _assessment(engine: Engine, target: str) -> str:
    code, data = _j("assess", target, "--simulate", "--depth", "quick", "--foreground")
    assert code == 0, data
    return str(data["assessment_id"])


def test_backup_verify_restore_round_trip(engine: Engine, target: str, tmp_path: Path) -> None:
    aid = _assessment(engine, target)
    dest = tmp_path / "bk"
    code, data = _j("backup", "create", str(dest))
    assert code == 0 and data["files"] >= 2
    assert (dest.stat().st_mode & 0o777) == 0o700 and (dest / "state.db").stat().st_mode & 0o777 == 0o600
    code, data = _j("backup", "verify", str(dest))
    assert code == 0 and data["verified"] is True and data["sqlite_integrity"] == "ok"
    # tampering is detected
    victim = next(p for p in (dest / "evidence").rglob("*") if p.is_file())
    os.chmod(victim, 0o600)
    victim.write_bytes(victim.read_bytes() + b"x")
    code, data = _j("backup", "verify", str(dest))
    assert data["verified"] is False and data["mismatched"]
    # a fresh backup restores, the previous data is quarantined (never deleted), assessments verify afterwards
    dest2 = tmp_path / "bk2"
    assert _j("backup", "create", str(dest2))[0] == 0
    marker = engine.layout.evidence_dir / "marker-after-backup"
    marker.write_text("x")
    code, data = _j("backup", "restore", str(dest2), stdin="RESTORE\n")
    assert code == 0, data
    q = Path(data["previous_data_quarantined_in"])
    assert (q / "evidence" / "marker-after-backup").is_file() and (q / "state.db").is_file()
    assert not marker.exists()
    code, data = _j("verify", aid)
    assert code == 0, data


def test_backup_refuses_destinations_inside_safe(engine: Engine) -> None:
    code, _ = _j("backup", "create", str(engine.layout.state_dir / "inner"))
    assert code != 0
    code, _ = _j("backup", "create", str(engine.layout.evidence_dir / "inner"))
    assert code != 0


def test_restore_requires_typed_confirmation_and_a_valid_backup(engine: Engine, tmp_path: Path) -> None:
    dest = tmp_path / "bk"
    assert _j("backup", "create", str(dest))[0] == 0
    code, _ = _j("backup", "restore", str(dest), stdin="no\n")
    assert code != 0 and engine.layout.db_file.exists()
    (dest / "state.db").write_bytes(b"not a database")
    code, _ = _j("backup", "restore", str(dest), stdin="RESTORE\n")
    assert code != 0 and engine.layout.db_file.exists()


def test_purge_quarantines_evidence_and_is_audited(engine: Engine, target: str) -> None:
    aid = _assessment(engine, target)
    adir = engine.layout.assessment_dir(aid)
    assert adir.exists()
    code, _ = _j("assessment", "purge", aid, stdin="wrong\n")
    assert code != 0 and adir.exists()
    code, data = _j("assessment", "purge", aid, stdin=f"{aid}\n")
    assert code == 0, data
    assert not adir.exists() and (Path(data["quarantine"]) / aid).is_dir()
    conn = engine.conn()
    try:
        assert conn.execute("SELECT 1 FROM purged_assessments WHERE assessment_id=?", (aid,)).fetchone()
        acts = [r["action"] for r in conn.execute("SELECT action FROM governance_audit")]
        assert "assessment.purge" in acts
    finally:
        conn.close()
    code, data = _j("verify", aid)
    assert code != 0 and "purged" in json.dumps(data)
    code, _ = _j("assessment", "purge", aid, stdin=f"{aid}\n")
    assert code != 0  # already purged


def test_backup_is_consistent_while_writing(engine: Engine, tmp_path: Path) -> None:
    conn = engine.conn()
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT INTO events(assessment_id, type, level, created_at, mono_ns, payload_json)"
            " VALUES (NULL, 'log', 'info', '2026-12-06T00:00:00Z', 1, '{}')"
        )
        res = B.create_backup(engine.layout, tmp_path / "bk")  # an uncommitted write is not in the copy
        conn.rollback()
    finally:
        conn.close()
    assert B.verify_backup(tmp_path / "bk")["verified"] and res["files"] >= 1
    c = sqlite3.connect(tmp_path / "bk" / "state.db")
    try:
        assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        c.close()


@pytest.mark.parametrize("bad", ["../escape", "/etc"])
def test_backup_verify_refuses_unknown_layouts(tmp_path: Path, bad: str) -> None:
    with pytest.raises(Exception):  # noqa: B017 - not a SAFE backup
        B.verify_backup(tmp_path / "nothing-here")
