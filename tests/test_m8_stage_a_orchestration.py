"""Stage A orchestration (M8 regression for the 2026-12-05 import failure): concurrent runs on one evaluation home,
idempotent round creation, stale-state recovery through SAFE's supported resume, and preservation of request and
response files. Synthetic corpus in pytest's temporary directory; static assessments run without scanner tools."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from safe_framework.engine import controller


def _content(p: Path) -> bytes:
    """A work file's content for comparison. Each step refreshes ``observed-metadata.json`` with the time of the
    observation (one-second resolution); everything else in it must stay identical."""
    if p.name != "observed-metadata.json":
        return p.read_bytes()
    doc = json.loads(p.read_text())
    doc.pop("observed_at")
    return json.dumps(doc, sort_keys=True).encode()


def _digest(d: Path) -> dict[str, str]:
    return {p.name: hashlib.sha256(_content(p)).hexdigest() for p in sorted(d.glob("*")) if p.is_file()}


class _Later:
    """A clock one year ahead for ``m8_claude_metadata``: a step's observation time always differs from the
    previous step's, as it does whenever the two steps fall in different seconds (hosted CI, 2026-12-05)."""

    @staticmethod
    def now(tz: Any = None) -> Any:
        from datetime import UTC, datetime, timedelta

        return datetime.now(tz or UTC) + timedelta(days=365)


def _counts(home: Path) -> dict[str, int]:
    c = sqlite3.connect(home / "state" / "state.db")
    try:
        return {
            "assessments": c.execute("SELECT count(*) FROM assessments").fetchone()[0],
            "ai_sessions": c.execute("SELECT count(*) FROM ai_sessions").fetchone()[0],
            "ai_requests": c.execute("SELECT count(*) FROM ai_requests").fetchone()[0],
            "keys": c.execute("SELECT count(DISTINCT idempotency_key) FROM assessments").fetchone()[0],
        }
    finally:
        c.close()


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from tools import m8_stage_a

    from safe_framework.scanners.sandbox import sandbox_available

    if (why := sandbox_available()) is not None:
        pytest.skip(f"static assessments need the scanner sandbox: {why}")
    empty = tmp_path / "no-tools"
    empty.mkdir()
    monkeypatch.setenv("SAFE_TOOLS_DIR", str(empty))
    h = tmp_path / "stage-a"
    h.mkdir()
    monkeypatch.setenv("SAFE_STATE_DIR", str(h / "state"))
    monkeypatch.setenv("SAFE_EVIDENCE_DIR", str(h / "evidence"))
    controller.initialize()
    cfg = h / "state" / "config.yaml"
    import yaml

    doc = yaml.safe_load(cfg.read_text()) or {}
    doc.setdefault("supervision", {})["runner_spawn_grace_seconds"] = 1  # lets a stale QUEUED state appear quickly
    cfg.write_text(yaml.safe_dump(doc))
    assert m8_stage_a.run_locked(h) == m8_stage_a.WAITING  # setup + first step (exports requests)
    return h


def test_a_concurrent_run_is_a_conflict_and_changes_nothing(home: Path) -> None:
    from tools import m8_stage_a

    before_files, before_db = _digest(home / "work"), _counts(home)
    state_before = (home / "stage-a.json").read_bytes()
    with m8_stage_a.home_lock(home):  # another run holds the home
        assert m8_stage_a.run_locked(home) == m8_stage_a.CONFLICT
    assert _digest(home / "work") == before_files and _counts(home) == before_db
    assert (home / "stage-a.json").read_bytes() == state_before
    assert m8_stage_a.run_locked(home) == m8_stage_a.WAITING  # the lock is released: the next run proceeds


def test_round_creation_is_idempotent_even_after_lost_state(home: Path) -> None:
    from tools import m8_stage_a

    first = _counts(home)
    assert m8_stage_a.run_locked(home) == m8_stage_a.WAITING
    assert _counts(home) == first  # a second run creates no assessment, session or request
    # a run that stopped after creating a session but before recording it: drop the last session from the state
    state = json.loads((home / "stage-a.json").read_text())
    exported = {b["session"] for b in state.get("bundles", [])}  # round 3 is suspended: it exports nothing
    lost = state["sessions"].pop(max(i for i, x in enumerate(state["sessions"]) if x["session"] in exported))
    state["bundles"] = [b for b in state.get("bundles", []) if b["session"] != lost["session"]]
    state["exports"] = [e for e in state["exports"] if e["session"] != lost["session"]]
    (home / "stage-a.json").write_text(json.dumps(state))
    assert m8_stage_a.run_locked(home) == m8_stage_a.WAITING
    after = _counts(home)
    assert after["assessments"] == first["assessments"] and after["ai_sessions"] == first["ai_sessions"]
    assert after["keys"] == after["assessments"]  # never a duplicate assessment
    recovered = json.loads((home / "stage-a.json").read_text())
    assert [s["session"] for s in recovered["sessions"]].count(lost["session"]) == 1  # the existing session was reused
    # its already-written requests are re-linked from SAFE's export records, not exported again
    relinked = [e for e in recovered["exports"] if e["session"] == lost["session"]]
    assert relinked and all(e.get("recovered") for e in relinked)
    assert len({e["n"] for e in recovered["exports"]}) == len(recovered["exports"])  # no duplicate request numbers
    assert after["ai_requests"] == first["ai_requests"]


def test_stale_queued_assessment_is_recovered_through_supported_resume(home: Path) -> None:
    from tools import m8_stage_a

    engine = controller.open_engine()
    row, _ = controller.create_assessment(
        engine, "svc-beta", "deep", simulate=False, static=True, catalogs=[], idempotency_key="stale-test-key"
    )
    controller.start_assessment(engine, row["id"], foreground=True)  # QUEUED; its runner never starts (crash)
    time.sleep(1.3)  # past the configured spawn grace: reconciliation finds no live runner
    aid, sid = m8_stage_a.ensure_session(engine, "svc-beta", "deep", "stale-test-key", [], "manual", "test")
    assert aid == str(row["id"]) and sid
    assert controller.get_status(engine, aid)["state"] in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS")
    again = m8_stage_a.ensure_session(engine, "svc-beta", "deep", "stale-test-key", [], "manual", "test")
    assert again == (aid, sid)  # idempotent: same assessment, same session


def test_a_live_runner_is_reported_as_conflict_not_forced(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tools import m8_stage_a

    state = json.loads((home / "stage-a.json").read_text())
    state["sessions"] = [s for s in state["sessions"] if s.get("scope") != "review_only"]  # round 3 must be created
    (home / "stage-a.json").write_text(json.dumps(state))
    before_files = _digest(home / "work")
    real = controller.get_status

    def running(engine: Any, aid: str, **kw: Any) -> dict[str, Any]:
        st = real(engine, aid, **kw)
        return {**st, "state": "RUNNING"}  # another live worker owns it

    monkeypatch.setattr(controller, "get_status", running)
    assert m8_stage_a.run_locked(home) == m8_stage_a.CONFLICT
    assert _digest(home / "work") == before_files  # nothing imported or exported; responses untouched


def test_suspended_round_three_is_preserved_and_needs_no_owner_action(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from tools import m8_stage_a

    assert m8_stage_a.ROUND3_SUSPENDED  # owner decision 2026-12-05
    state = json.loads((home / "stage-a.json").read_text())
    pick = state["sessions"][0]
    pick["scope"] = "review_only"  # as round 3's sessions are
    (home / "stage-a.json").write_text(json.dumps(state))
    before_files, before_db = _digest(home / "work"), _counts(home)
    monkeypatch.setattr(sys.modules["m8_claude_metadata"], "datetime", _Later)
    capsys.readouterr()
    m8_stage_a.run_locked(home)
    out = capsys.readouterr().out
    numbers = next(b["numbers"] for b in state["bundles"] if b["session"] == pick["session"])
    for n in numbers:
        assert f"request-{n:03d}.md: SUSPENDED" in out
        assert f"request-{n:03d}.md: not answered" not in out  # not listed as owner action
    assert f"requests_suspended={len(numbers)}" in out
    assert _digest(home / "work") == before_files and _counts(home) == before_db  # nothing deleted or re-exported
    observed = json.loads((home / "work" / "observed-metadata.json").read_text())
    assert observed["observed_at"].startswith(str(_Later.now().year))  # refreshed by this step, the rest identical
