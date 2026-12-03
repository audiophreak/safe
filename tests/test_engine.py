"""Assessment engine lifecycle with real runner and worker processes (synthetic workloads only).

Covers AC-M1-02 (idempotent create), AC-M1-03 (graceful stop of 3 worker trees), AC-M1-05 (runner
SIGKILL at 5 points, resume determinism), worker failure/timeout handling, orphan recovery,
duplicate/stale runners, checkpoint/resume semantics, revalidation and resource safeguards.
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from safe_framework.engine import controller
from safe_framework.engine import runner as runner_mod
from safe_framework.engine.controller import Engine
from safe_framework.errors import (
    AuthorizationDenied,
    Conflict,
    InsufficientStorage,
    IntegrityViolation,
    PrerequisiteMissing,
    ValidationFailed,
)
from safe_framework.policy.manifest import parse_manifest
from safe_framework.store import repo
from tests.conftest import ConfigWriter, events, live_owned, start, wait_final, wait_for

pytestmark = pytest.mark.slow


def _keys_matching(obj: Any, words: tuple[str, ...]) -> list[str]:
    found: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if any(re.search(rf"(^|_){w}(_|$)", str(k).lower()) for w in words):
                found.append(str(k))
            found += _keys_matching(v, words)
    elif isinstance(obj, list):
        for v in obj:
            found += _keys_matching(v, words)
    return found


def status(engine: Engine, aid: str) -> dict[str, Any]:
    return controller.get_status(engine, aid)


def unit_rows(engine: Engine, aid: str) -> list[dict[str, Any]]:
    conn = engine.conn()
    try:
        return [
            dict(r)
            for r in conn.execute("SELECT * FROM work_units WHERE assessment_id=? ORDER BY phase_key, unit_key", (aid,))
        ]
    finally:
        conn.close()


def runner_pid(engine: Engine, aid: str) -> int:
    conn = engine.conn()
    try:
        row = repo.get_assessment(conn, aid)
        r = conn.execute(
            "SELECT pid FROM runners WHERE assessment_id=? AND run_epoch=? AND state='active'", (aid, row["run_epoch"])
        ).fetchone()
        return int(r["pid"]) if r else 0
    finally:
        conn.close()


def baseline(engine: Engine, target: str) -> str:
    aid = start(engine, target, key="baseline")
    st = wait_final(engine, aid)
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS"
    return str(st["outcome"]["results_sha256"])


# --------------------------------------------------------------------------- happy path & honesty


def test_quick_assessment_completes_honestly(engine: Engine, target: str) -> None:
    aid = start(engine, target)
    st = wait_final(engine, aid)
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS"
    assert st["security_verdict"] == "NOT_ASSESSED" and st["outcome"]["security_verdict"] == "NOT_ASSESSED"
    assert st["cleanup_status"] == "verified"
    assert st["work_units"]["completed"] == st["work_units"]["total"] == 13
    assert all("simulated" in lim or "NOT TESTED" in lim for lim in st["outcome"]["limitations"])
    phases = {p["phase"]: p for p in st["phases"]}
    assert phases["preflight"]["availability"] == "implemented" and not phases["preflight"]["simulated"]
    assert phases["secrets"]["simulated"] is True
    assert not _keys_matching(st, ("percent", "eta", "estimate", "remaining_time"))
    assert live_owned(engine, aid) == []
    conn = engine.conn()
    workers = conn.execute("SELECT state FROM workers WHERE assessment_id=?", (aid,)).fetchall()
    evidence = conn.execute("SELECT relpath, sha256, simulated FROM evidence WHERE assessment_id=?", (aid,)).fetchall()
    conn.close()
    assert workers and {w["state"] for w in workers} == {"EXITED_OK"}
    assert evidence and all(e["simulated"] == 1 for e in evidence)
    adir = engine.layout.assessment_dir(aid)
    for e in evidence:
        assert (adir / e["relpath"]).stat().st_mode & 0o777 == 0o600
    assert list((adir / "tmp").iterdir()) == []  # temporary directory cleaned up
    seqs = [e["seq"] for e in events(engine, aid)]
    assert seqs == sorted(seqs)
    types = {e["type"] for e in events(engine, aid)}
    assert {"state", "phase", "work_unit", "worker_start", "worker_exit", "progress", "checkpoint"} <= types


def test_standard_depth_reports_dynamic_not_tested(engine: Engine, target: str) -> None:
    aid = start(engine, target, depth="standard")
    st = wait_final(engine, aid)
    phases = {p["phase"]: p for p in st["phases"]}
    assert phases["dynamic"]["state"] == "SKIPPED" and phases["dynamic"]["availability"] == "not_available"
    assert any("dynamic: NOT TESTED" in lim for lim in st["outcome"]["limitations"])
    assert st["outcome"]["statistics"]["simulated_model_turns"] == 6
    usage = events(engine, aid, "model_usage")
    assert len(usage) == 6 and all(u["payload"]["billing_kind"] == "none" for u in usage)


def test_real_assessment_refused_without_simulate(engine: Engine, target: str) -> None:
    with pytest.raises(PrerequisiteMissing, match="NO security analysis"):
        controller.create_assessment(engine, target, "quick", simulate=False)
    with pytest.raises(ValidationFailed):
        controller.create_assessment(engine, target, "extreme", simulate=True)
    with pytest.raises(ValidationFailed):
        controller.create_assessment(engine, target, "quick", simulate=True, idempotency_key="bad key!")


# --------------------------------------------------------------------------- idempotency & concurrency


def test_fifty_concurrent_creates_yield_one_assessment(engine: Engine, target: str) -> None:
    """AC-M1-02."""
    ids: list[str] = []
    errors: list[BaseException] = []
    barrier = threading.Barrier(50)

    def create() -> None:
        try:
            barrier.wait()
            row, _ = controller.create_assessment(engine, target, "quick", simulate=True, idempotency_key="same-key")
            ids.append(str(row["id"]))
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=create) for _ in range(50)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert len(ids) == 50 and len(set(ids)) == 1
    conn = engine.conn()
    assert conn.execute("SELECT count(*) FROM assessments").fetchone()[0] == 1
    conn.close()


def test_idempotency_key_conflict(engine: Engine, target: str) -> None:
    controller.create_assessment(engine, target, "quick", simulate=True, idempotency_key="k1")
    with pytest.raises(Conflict, match="different parameters"):
        controller.create_assessment(engine, target, "deep", simulate=True, idempotency_key="k1")


def test_concurrent_starts_spawn_exactly_one_runner(engine: Engine, target: str) -> None:
    row, _ = controller.create_assessment(engine, target, "quick", simulate=True)
    aid = row["id"]
    spawned: list[int] = []
    lock = threading.Lock()

    def counting_spawn(layout: Any, a: str, epoch: int) -> subprocess.Popen[bytes]:
        with lock:
            spawned.append(epoch)
        from safe_framework.supervision.spawn import spawn_runner

        return spawn_runner(layout, a, epoch)

    barrier = threading.Barrier(20)
    results: list[bool] = []

    def go() -> None:
        barrier.wait()
        _, did = controller.start_assessment(engine, aid, spawn=counting_spawn)
        results.append(did)

    threads = [threading.Thread(target=go) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert spawned == [1] and results.count(True) == 1
    wait_final(engine, aid)
    conn = engine.conn()
    assert conn.execute("SELECT count(*) FROM runners WHERE assessment_id=?", (aid,)).fetchone()[0] == 1
    conn.close()


def test_duplicate_and_stale_runners_refused(configure: ConfigWriter, target: str) -> None:
    eng = configure(simulation={"work_unit_seconds": 1.5})
    aid = start(eng, target)
    assert wait_for(lambda: runner_pid(eng, aid) > 0, 15)
    env = {**os.environ}
    dup = subprocess.run(
        [sys.executable, "-m", "safe_framework.engine.runner", "--assessment", aid, "--epoch", "1"],
        env=env,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert dup.returncode == runner_mod.EXIT_CLAIM_REFUSED
    stale = subprocess.run(
        [sys.executable, "-m", "safe_framework.engine.runner", "--assessment", aid, "--epoch", "0"],
        env=env,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert stale.returncode == runner_mod.EXIT_CLAIM_REFUSED
    controller.stop_assessment(eng, aid, grace=2)
    assert status(eng, aid)["state"] == "STOPPED"


def test_deep_lock_and_capacity(configure: ConfigWriter, target: str) -> None:
    eng = configure(simulation={"work_unit_seconds": 2.0})
    a1 = start(eng, target, depth="deep", key="d1")
    row, _ = controller.create_assessment(eng, target, "deep", simulate=True, idempotency_key="d2")
    with pytest.raises(Conflict, match="Deep"):
        controller.start_assessment(eng, row["id"])
    assert status(eng, row["id"])["state"] == "CREATED"
    a3 = start(eng, target, depth="quick", key="q1")
    row4, _ = controller.create_assessment(eng, target, "quick", simulate=True, idempotency_key="q2")
    with pytest.raises(Conflict, match="concurrency limit"):
        controller.start_assessment(eng, row4["id"])
    for a in (a1, a3):
        controller.stop_assessment(eng, a, grace=2)


def test_disk_preflight_blocks_start(configure: ConfigWriter, target: str) -> None:
    eng = configure(storage={"assessment_quota_bytes": 2**60, "preflight_free_multiplier": 2.0})
    row, _ = controller.create_assessment(eng, target, "quick", simulate=True)
    with pytest.raises(InsufficientStorage):
        controller.start_assessment(eng, row["id"])
    assert status(eng, row["id"])["state"] == "CREATED"


# --------------------------------------------------------------------------- stop


def test_graceful_stop_with_three_worker_trees(configure: ConfigWriter, target: str) -> None:
    """AC-M1-03: STOPPED within grace + 10 s, zero owned processes, no dispatch after STOP_REQUESTED."""
    eng = configure(
        concurrency={"workers_per_runner": 3},
        simulation={"work_units_per_phase": 3, "work_unit_seconds": 60, "worker_children": 2},
    )
    aid = start(eng, target)

    def three_active() -> bool:
        conn = eng.conn()
        try:
            return (
                conn.execute(
                    "SELECT count(*) FROM workers WHERE assessment_id=? AND state='ACTIVE'", (aid,)
                ).fetchone()[0]
                == 3
            )
        finally:
            conn.close()

    assert wait_for(three_active, 30)
    assert len(live_owned(eng, aid)) >= 3
    grace = 5.0
    t0 = time.monotonic()
    st = controller.stop_assessment(eng, aid, grace=grace)
    elapsed = time.monotonic() - t0
    assert st["state"] == "STOPPED" and st["cleanup_status"] == "verified"
    assert elapsed <= grace + 10
    assert live_owned(eng, aid) == []
    evs = events(eng, aid)
    stop_seq = next(e["seq"] for e in evs if e["type"] == "state" and e["payload"]["to"] == "STOP_REQUESTED")
    assert not [e for e in evs if e["seq"] > stop_seq and e["type"] in ("worker_start", "model_usage")]
    assert {u["state"] for u in unit_rows(eng, aid) if u["phase_key"] == "secrets"} == {"CANCELLED"}
    conn = eng.conn()
    wstates = {r["state"] for r in conn.execute("SELECT state FROM workers WHERE assessment_id=?", (aid,))}
    conn.close()
    assert wstates <= {"TERMINATED", "EXITED_OK", "EXITED_ERROR"}


def test_stop_escalates_for_workers_ignoring_signals(configure: ConfigWriter, target: str) -> None:
    eng = configure(
        simulation={"work_units_per_phase": 1, "faults": {"secrets/u01": "ignore_signals"}},
        supervision={"term_grace_seconds": 1},
    )
    aid = start(eng, target)
    assert wait_for(lambda: any(e["payload"].get("phase") == "secrets" for e in events(eng, aid, "worker_start")), 30)
    st = controller.stop_assessment(eng, aid, grace=1)
    assert st["state"] == "STOPPED"
    assert live_owned(eng, aid) == []
    sigs = [e["payload"]["signal"] for e in events(eng, aid, "supervision") if e["payload"].get("action") == "signal"]
    assert sigs[:3] == ["SIGINT", "SIGTERM", "SIGKILL"]
    conn = eng.conn()
    assert (
        conn.execute(
            "SELECT state FROM workers WHERE assessment_id=? ORDER BY started_at DESC LIMIT 1", (aid,)
        ).fetchone()["state"]
        == "KILLED"
    )
    conn.close()


def test_force_stop_requires_confirmation_and_kills_immediately(configure: ConfigWriter, target: str) -> None:
    eng = configure(simulation={"work_unit_seconds": 60, "worker_children": 2})
    aid = start(eng, target)
    assert wait_for(lambda: len(live_owned(eng, aid)) >= 1, 30)
    with pytest.raises(ValidationFailed, match="confirm"):
        controller.stop_assessment(eng, aid, force=True)
    rpid = runner_pid(eng, aid)
    t0 = time.monotonic()
    st = controller.stop_assessment(eng, aid, force=True, confirm_force=True)
    assert time.monotonic() - t0 < 15
    assert st["state"] == "STOPPED" and live_owned(eng, aid) == []
    from safe_framework.supervision import procinfo

    info = procinfo.proc_info(rpid)
    assert info is None or info.zombie


def test_stop_is_idempotent_and_rejected_when_final(engine: Engine, target: str) -> None:
    aid = start(engine, target)
    wait_final(engine, aid)
    with pytest.raises(Conflict, match="nothing to stop"):
        controller.stop_assessment(engine, aid)
    row, _ = controller.create_assessment(engine, target, "quick", simulate=True, idempotency_key="never-started")
    with pytest.raises(Conflict):
        controller.stop_assessment(engine, row["id"])


@pytest.mark.parametrize("fault", ["escape_descendant", "escape_descendant_late"])
def test_escaped_descendant_is_tracked_and_terminated(configure: ConfigWriter, target: str, fault: str) -> None:
    """``escape_descendant_late`` reproduces the hosted-CI race: the descendant is first seen inside the worker's
    group and only then calls setsid; supervision must still notice, re-record and terminate it."""
    eng = configure(simulation={"work_units_per_phase": 1, "work_unit_seconds": 60, "faults": {"secrets/u01": fault}})
    aid = start(eng, target)

    def escaped_seen() -> bool:
        return any(
            e["payload"].get("warning") == "descendant left the worker process group"
            for e in events(eng, aid, "supervision")
        )

    if not wait_for(escaped_seen, 30):  # diagnostics for hosted CI, where this intermittently fails
        from safe_framework.supervision import procinfo

        st = controller.get_status(eng, aid)
        conn = eng.conn()
        owned = [
            dict(r) for r in conn.execute("SELECT pid, kind, note FROM owned_processes WHERE assessment_id=?", (aid,))
        ]
        phases = [
            dict(r) for r in conn.execute("SELECT phase_key, state FROM phase_executions WHERE assessment_id=?", (aid,))
        ]
        conn.close()
        table = procinfo.process_table()
        raise AssertionError(
            {
                "state": st["state"],
                "phases": phases,
                "owned": owned,
                "supervision": [e["payload"] for e in events(eng, aid, "supervision")][-10:],
                "descendants_of_owned": {
                    o["pid"]: [(d.pid, d.pgid) for d in procinfo.descendants(int(o["pid"]), table)] for o in owned
                },
            }
        )
    conn = eng.conn()
    esc = conn.execute(
        "SELECT pid FROM owned_processes WHERE assessment_id=? AND kind='descendant' AND note LIKE 'escaped%'", (aid,)
    ).fetchone()
    conn.close()
    st = controller.stop_assessment(eng, aid, grace=2)
    assert st["state"] == "STOPPED"
    assert live_owned(eng, aid) == []
    from safe_framework.supervision import procinfo

    info = procinfo.proc_info(int(esc["pid"]))
    assert info is None or info.zombie or info.ppid != os.getpid()  # gone (or reused by an unrelated process)


# --------------------------------------------------------------------------- failures, retries, timeouts


def test_worker_failure_fails_required_phase(configure: ConfigWriter, target: str) -> None:
    eng = configure(simulation={"faults": {"sast/u02": "fail"}})
    aid = start(eng, target)
    st = wait_final(eng, aid)
    assert st["state"] == "FAILED" and "sast" in st["state_reason"]
    phases = {p["phase"]: p for p in st["phases"]}
    assert phases["sast"]["state"] == "FAILED"
    assert phases["configuration"]["state"] == "PENDING"  # no further phases run after a required failure
    assert phases["configuration"]["work_units"] == {"PENDING": 2}
    unit = next(u for u in unit_rows(eng, aid) if u["phase_key"] == "sast" and u["unit_key"] == "u02")
    assert unit["state"] == "FAILED" and unit["result_sha256"] is None  # never reported as verified
    with pytest.raises(Conflict, match="retry-failed"):
        controller.resume_assessment(eng, aid)


def test_transient_failure_is_retried(configure: ConfigWriter, target: str) -> None:
    eng = configure(simulation={"faults": {"secrets/u01": "transient_fail_once"}})
    aid = start(eng, target)
    st = wait_final(eng, aid)
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS"
    assert st["outcome"]["statistics"]["retries"] == 1
    assert any(e["payload"].get("state") == "RETRYING" for e in events(eng, aid, "work_unit"))


def test_timeout_is_failure(configure: ConfigWriter, target: str) -> None:
    eng = configure(
        simulation={"work_units_per_phase": 1, "faults": {"secrets/u01": "timeout"}},
        supervision={"work_unit_timeout_seconds": 1, "max_attempts": 2},
    )
    aid = start(eng, target)
    st = wait_final(eng, aid)
    assert st["state"] == "FAILED"
    unit = next(u for u in unit_rows(eng, aid) if u["phase_key"] == "secrets")
    assert unit["state"] == "TIMED_OUT" and unit["attempts"] == 2
    assert live_owned(eng, aid) == []


def test_failed_resume_with_retry(configure: ConfigWriter, target: str) -> None:
    eng = configure(simulation={"faults": {"sast/u02": "fail"}})
    aid = start(eng, target)
    assert wait_final(eng, aid)["state"] == "FAILED"
    eng2 = configure()  # global config changes do not alter the recorded assessment configuration
    _row, notes = controller.resume_assessment(eng2, aid, retry_failed=True)
    assert any("configuration snapshot" in n for n in notes)
    st = wait_final(eng2, aid)
    assert st["state"] == "FAILED"  # the recorded fault still applies: no silent success


# --------------------------------------------------------------------------- crash recovery & resume


@pytest.mark.parametrize(
    "point",
    [
        {"simulation": {"crash_runner_after_prepare": True}},
        {"simulation": {"faults": {"sast/u01": "crash_runner_before"}}},
        {"simulation": {"faults": {"secrets/u02": "crash_runner_during"}, "work_unit_seconds": 0.4}},
        {"simulation": {"faults": {"dependencies/u01": "crash_runner_after"}}},
        {"external_kill": True},
    ],
    ids=["after_prepare", "before_unit", "during_worker", "after_checkpoint", "external_sigkill"],
)
def test_runner_sigkill_then_resume_is_deterministic(
    configure: ConfigWriter, target: str, point: dict[str, Any]
) -> None:
    """AC-M1-05: kill -9 of the runner → INTERRUPTED within 30 s; resume gives identical results."""
    eng = configure()
    expected = baseline(eng, target)
    overrides = {k: v for k, v in point.items() if k != "external_kill"}
    if point.get("external_kill"):
        overrides = {"simulation": {"work_unit_seconds": 0.3}}
    eng = configure(**overrides)
    aid = start(eng, target, key="crash")
    if point.get("external_kill"):
        assert wait_for(lambda: status(eng, aid)["work_units"]["completed"] >= 4, 30)
        os.kill(runner_pid(eng, aid), signal.SIGKILL)
    t0 = time.monotonic()
    assert wait_for(lambda: status(eng, aid)["state"] == "INTERRUPTED", 30)
    assert time.monotonic() - t0 <= 30
    assert live_owned(eng, aid) == []  # orphaned workers were terminated by reconciliation
    before = {(u["phase_key"], u["unit_key"]): u for u in unit_rows(eng, aid)}
    completed_before = {k for k, u in before.items() if u["state"] == "SUCCEEDED" and k[0] != "preflight"}
    assert all(u["state"] != "RUNNING" for u in before.values())  # interrupted ≠ running ≠ completed
    starts_before = len(events(eng, aid, "worker_start"))
    controller.resume_assessment(eng, aid)
    st = wait_final(eng, aid)
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS"
    assert st["outcome"]["results_sha256"] == expected
    after = {(u["phase_key"], u["unit_key"]): u for u in unit_rows(eng, aid)}
    for k in completed_before:
        assert after[k]["attempts"] == before[k]["attempts"]  # completed work was not repeated
    new_starts = list(events(eng, aid, "worker_start"))[starts_before:]
    assert not {(e["payload"]["phase"], e["payload"]["unit"]) for e in new_starts} & completed_before
    assert st["run_epoch"] == 2


def test_reconcile_marks_vanished_queued_runner(engine: Engine, target: str) -> None:
    row, _ = controller.create_assessment(engine, target, "quick", simulate=True)

    def no_runner(layout: Any, a: str, epoch: int) -> subprocess.Popen[bytes]:
        from safe_framework.supervision.spawn import track_child

        return track_child(subprocess.Popen([sys.executable, "-c", "pass"]))  # exits without claiming

    controller.start_assessment(engine, row["id"], spawn=no_runner)
    assert wait_for(lambda: status(engine, row["id"])["state"] == "INTERRUPTED", 20)


def test_spawn_failure_marks_failed(engine: Engine, target: str) -> None:
    row, _ = controller.create_assessment(engine, target, "quick", simulate=True)

    def broken(layout: Any, a: str, epoch: int) -> subprocess.Popen[bytes]:
        raise OSError("cannot fork")

    with pytest.raises(Exception, match="could not be started"):
        controller.start_assessment(engine, row["id"], spawn=broken)
    assert status(engine, row["id"])["state"] == "FAILED"


def test_resume_refuses_changed_snapshot_unless_revalidated(configure: ConfigWriter, target: str) -> None:
    eng = configure(simulation={"work_unit_seconds": 0.3})
    expected = baseline(eng, target)
    aid = start(eng, target, key="tamper")
    assert wait_for(lambda: status(eng, aid)["work_units"]["completed"] >= 4, 30)
    controller.stop_assessment(eng, aid, grace=2)
    snap = eng.layout.assessment_dir(aid) / "snapshot"
    snap.chmod(0o700)
    (snap / "app.py").chmod(0o600)
    (snap / "app.py").write_text("tampered\n")
    with pytest.raises(IntegrityViolation, match="--revalidate"):
        controller.resume_assessment(eng, aid)
    _row, notes = controller.resume_assessment(eng, aid, revalidate=True)
    assert any("quarantined" in n for n in notes)
    st = wait_final(eng, aid)
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS" and st["outcome"]["results_sha256"] == expected
    assert any(p.name.startswith("snapshot-") for p in (eng.layout.assessment_dir(aid) / "quarantine").iterdir())


def test_manifest_expiry_requires_reauthorization(configure: ConfigWriter, target: str) -> None:
    from datetime import UTC, datetime, timedelta

    eng = configure(simulation={"work_unit_seconds": 0.3})
    now = datetime.now(UTC)
    m = parse_manifest(
        {
            "scope": "s",
            "authorized_by": "owner",
            "authorized_at": now - timedelta(seconds=5),
            # long enough that a slow hosted runner stops the run before expiry (a mid-run expiry correctly
            # FAILS the assessment, which is a different scenario); expiry is then awaited after the stop
            "valid_until": now + timedelta(seconds=20),
        }
    )
    row, _ = controller.create_assessment(eng, target, "quick", simulate=True, manifest=m)
    aid = row["id"]
    controller.start_assessment(eng, aid)
    assert wait_for(lambda: status(eng, aid)["work_units"]["completed"] >= 2, 15)
    controller.stop_assessment(eng, aid, grace=2)
    assert status(eng, aid)["state"] == "STOPPED"  # stopped while the manifest was still valid
    time.sleep(max(0.0, (m.valid_until - datetime.now(UTC)).total_seconds()) + 0.5)
    with pytest.raises(AuthorizationDenied, match="expired"):
        controller.resume_assessment(eng, aid)
    m2 = parse_manifest(
        {
            "scope": "s2",
            "authorized_by": "owner",
            "authorized_at": datetime.now(UTC),
            "valid_until": datetime.now(UTC) + timedelta(hours=1),
        }
    )
    _row, notes = controller.resume_assessment(eng, aid, manifest=m2)
    assert any("manifest changed" in n for n in notes)
    assert wait_final(eng, aid)["state"] == "COMPLETED_WITH_LIMITATIONS"


def test_resume_only_from_resumable_states(engine: Engine, target: str) -> None:
    aid = start(engine, target)
    wait_final(engine, aid)
    with pytest.raises(Conflict, match="only STOPPED"):
        controller.resume_assessment(engine, aid)


# --------------------------------------------------------------------------- resources (in-process runner)


def _run_in_process(eng: Engine, aid: str) -> int:
    conn = eng.conn()
    try:
        epoch = int(repo.get_assessment(conn, aid)["run_epoch"])
    finally:
        conn.close()
    return runner_mod.Runner(eng.layout, aid, epoch).run(install_signals=False)


def test_low_disk_pauses_with_waiting_for_dependency(
    configure: ConfigWriter, target: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = configure()
    row, _ = controller.create_assessment(eng, target, "quick", simulate=True)
    controller.start_assessment(eng, row["id"], foreground=True)
    calls = {"n": 0}

    def fake_below(*_a: Any, **_k: Any) -> bool:
        calls["n"] += 1
        return 3 <= calls["n"] <= 6

    monkeypatch.setattr(runner_mod, "below_reserve", fake_below)
    assert _run_in_process(eng, row["id"]) == 0
    st = status(eng, row["id"])
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS"
    seq = [e["payload"]["to"] for e in events(eng, row["id"], "state")]
    i = seq.index("WAITING_FOR_DEPENDENCY")
    assert seq[i + 1] == "RUNNING"


def test_storage_quota_exceeded_fails_assessment(configure: ConfigWriter, tmp_path: Path) -> None:
    from safe_framework.policy.targets import register_target
    from tests.conftest import make_repo

    eng = configure(storage={"assessment_quota_bytes": 1024 * 1024})
    big = make_repo(tmp_path / "bigrepo", {"blob.bin": "x" * (1024 * 1024 + 10)})
    conn = eng.conn()
    register_target(conn, eng.layout, str(big), "big", attested=True)
    conn.close()
    aid = start(eng, "big")
    st = wait_final(eng, aid)
    assert st["state"] == "FAILED" and "snapshot" in st["state_reason"]
    snap_unit = next(u for u in unit_rows(eng, aid) if u["phase_key"] == "snapshot")
    assert "quota" in (snap_unit["error"] or "")


def test_target_swapped_before_start_fails_preflight(
    engine: Engine, target: str, fixture_repo: Path, tmp_path: Path
) -> None:
    row, _ = controller.create_assessment(engine, target, "quick", simulate=True)
    fixture_repo.rename(tmp_path / "elsewhere")
    os.symlink(tmp_path / "elsewhere", fixture_repo)
    controller.start_assessment(engine, row["id"])
    st = wait_final(engine, row["id"])
    assert st["state"] == "FAILED" and "preflight" in st["state_reason"]
