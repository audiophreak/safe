"""AC-M8-03 failure/recovery campaign: ≥100 injected faults, 0 inconsistent states.

Every fault kind the engine supports is injected into every fault-injectable work unit of a simulated Quick
assessment (11 × 11 = 121 scenarios), plus 10 stop/resume interleavings. Each assessment snapshots its own
fault configuration at creation, so scenarios run in concurrent batches. After every scenario (and after
reconciling and resuming crashed runners) the real engine state is checked against invariants:

* the expected terminal outcome for the fault (failures FAIL, crashes INTERRUPT then complete on resume);
* no owned worker or descendant process survives (identity-validated);
* SQLite integrity check passes;
* the state-transition chain is consistent (each from-state is the previous to-state);
* no work unit is left RUNNING, and every SUCCEEDED unit has a result hash;
* the durable event log is strictly ordered.
"""

from __future__ import annotations

import itertools
from typing import Any

import pytest

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from tests.conftest import FINAL, ConfigWriter, live_owned, wait_for

FAULTS = (
    "fail",
    "transient_fail_once",
    "timeout",
    "hang",
    "ignore_signals",
    "escape_descendant",
    "escape_descendant_late",
    "crash_runner_before",
    "crash_runner_during",
    "crash_runner_after",
    None,  # control scenario: no fault
)
UNITS = (
    *(f"{p}/{u}" for p in ("secrets", "dependencies", "sast", "configuration", "evidence") for u in ("u01", "u02")),
    "gate_report/u01",
)
EXPECT = {
    "fail": "FAILED",
    "timeout": "FAILED",
    "hang": "FAILED",
    "ignore_signals": "FAILED",  # hangs and ignores SIGINT/SIGTERM: the timeout must escalate to SIGKILL
    "crash_runner_before": "INTERRUPTED",
    "crash_runner_during": "INTERRUPTED",
    "crash_runner_after": "INTERRUPTED",
}
SCENARIOS: list[tuple[str | None, str]] = list(itertools.product(FAULTS, UNITS))
BATCH = 8


def _config(fault: str | None, unit: str) -> dict[str, Any]:
    return {
        "simulation": {
            "work_units_per_phase": 2,
            "work_unit_seconds": 0.05,
            "worker_children": 1,
            "faults": {unit: fault} if fault else {},
        },
        "supervision": {
            "work_unit_timeout_seconds": 1.5,
            "max_attempts": 2,
            "retry_backoff_seconds": 0.05,
            "heartbeat_interval_seconds": 0.2,
            "grace_seconds": 1,
            "term_grace_seconds": 0.5,
        },
        "concurrency": {"max_concurrent_assessments": BATCH, "max_deep_assessments": 1},
    }


def _final(engine: Engine, aid: str, timeout: float = 90) -> str:
    st: dict[str, Any] = {}

    def done() -> bool:
        nonlocal st
        st = controller.get_status(engine, aid)
        return st["state"] in FINAL

    assert wait_for(done, timeout, 0.1), (aid, st.get("state"))
    return str(st["state"])


def _invariants(engine: Engine, aid: str, label: str) -> None:
    assert live_owned(engine, aid) == [], f"{label}: owned processes survived"
    conn = engine.conn()
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok", label
        prev = None
        for t in conn.execute(
            "SELECT from_state, to_state FROM state_transitions WHERE assessment_id=? ORDER BY id", (aid,)
        ):
            assert t["from_state"] == prev, f"{label}: transition chain broken at {t['from_state']}→{t['to_state']}"
            prev = t["to_state"]
        assert prev == conn.execute("SELECT state FROM assessments WHERE id=?", (aid,)).fetchone()[0], label
        running = conn.execute(
            "SELECT count(*) FROM work_units WHERE assessment_id=? AND state='RUNNING'", (aid,)
        ).fetchone()[0]
        assert running == 0, f"{label}: {running} unit(s) left RUNNING"
        no_hash = conn.execute(
            "SELECT count(*) FROM work_units WHERE assessment_id=? AND state='SUCCEEDED' AND result_sha256 IS NULL",
            (aid,),
        ).fetchone()[0]
        assert no_hash == 0, label
        seqs = [r[0] for r in conn.execute("SELECT seq FROM events WHERE assessment_id=? ORDER BY seq", (aid,))]
        assert seqs == sorted(set(seqs)), f"{label}: event log not strictly ordered"
    finally:
        conn.close()


@pytest.mark.slow
def test_failure_recovery_campaign(configure: ConfigWriter, target: str) -> None:
    results: list[tuple[str, str]] = []
    for batch in [SCENARIOS[i : i + BATCH] for i in range(0, len(SCENARIOS), BATCH)]:
        started: list[tuple[str, str | None, str, Engine]] = []
        for fault, unit in batch:
            eng = configure(**_config(fault, unit))
            row, _ = controller.create_assessment(
                eng, target, "quick", simulate=True, idempotency_key=f"campaign-{fault}-{unit}".replace("/", "_")
            )
            controller.start_assessment(eng, row["id"])
            started.append((str(row["id"]), fault, unit, eng))
        for aid, fault, unit, eng in started:
            label = f"{fault or 'none'}@{unit}"
            state = _final(eng, aid)
            expected = EXPECT.get(fault or "", "COMPLETED_WITH_LIMITATIONS")
            assert state == expected, f"{label}: {state} (expected {expected})"
            _invariants(eng, aid, label)
            if state == "INTERRUPTED":  # recovery: resume continues from the checkpoint and completes
                controller.resume_assessment(eng, aid)
                state = _final(eng, aid)
                assert state == "COMPLETED_WITH_LIMITATIONS", f"{label} after resume: {state}"
                _invariants(eng, aid, label + " (resumed)")
            results.append((label, state))
    assert len(results) == len(SCENARIOS) == 121


@pytest.mark.slow
def test_stop_resume_interleavings(configure: ConfigWriter, target: str) -> None:
    """10 stop/resume interleavings at different points; every one ends consistent and completes on resume."""
    eng = configure(
        simulation={"work_units_per_phase": 2, "work_unit_seconds": 0.4, "worker_children": 1},
        supervision={"grace_seconds": 1, "term_grace_seconds": 0.5, "heartbeat_interval_seconds": 0.2},
    )
    for n in range(10):
        row, _ = controller.create_assessment(eng, target, "quick", simulate=True, idempotency_key=f"stopresume-{n}")
        aid = str(row["id"])
        controller.start_assessment(eng, aid)
        assert wait_for(lambda a=aid, k=n % 5: controller.get_status(eng, a)["work_units"]["completed"] >= k, 60)
        st = controller.stop_assessment(eng, aid, grace=1, force=n % 3 == 0, confirm_force=n % 3 == 0)
        assert st["state"] in ("STOPPED", "COMPLETED_WITH_LIMITATIONS"), st["state"]
        _invariants(eng, aid, f"stop#{n}")
        if st["state"] == "STOPPED":
            controller.resume_assessment(eng, aid)
            assert _final(eng, aid) == "COMPLETED_WITH_LIMITATIONS"
        _invariants(eng, aid, f"stop#{n} (resumed)")
