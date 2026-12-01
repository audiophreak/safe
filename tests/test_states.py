"""State machine: exhaustive 13 × 13 transition check (AC-M1-01), history and epoch fencing."""

from __future__ import annotations

import itertools

import pytest

from safe_framework.engine import controller
from safe_framework.engine.states import (
    ASSESSMENT_TRANSITIONS,
    PHASE_TRANSITIONS,
    RESUMABLE_STATES,
    TERMINAL_STATES,
    WORK_UNIT_TRANSITIONS,
    WORKER_TRANSITIONS,
    AssessmentState,
    PhaseState,
    WorkerState,
    WorkUnitState,
)
from safe_framework.errors import Conflict, InvalidTransition
from safe_framework.store import repo
from safe_framework.store.db import write_tx

A = AssessmentState
ALL_PAIRS = list(itertools.product(list(A), list(A)))

# The M0 lifecycle diagram plus the two documented M1 additions (QUEUED -> FAILED/INTERRUPTED).
EXPECTED_ALLOWED = {
    (A.CREATED, A.QUEUED),
    (A.QUEUED, A.PREPARING),
    (A.QUEUED, A.STOP_REQUESTED),
    (A.QUEUED, A.FAILED),
    (A.QUEUED, A.INTERRUPTED),
    (A.PREPARING, A.RUNNING),
    (A.PREPARING, A.FAILED),
    (A.PREPARING, A.STOP_REQUESTED),
    (A.PREPARING, A.INTERRUPTED),
    (A.RUNNING, A.WAITING_FOR_APPROVAL),
    (A.RUNNING, A.WAITING_FOR_DEPENDENCY),
    (A.RUNNING, A.COMPLETED),
    (A.RUNNING, A.COMPLETED_WITH_LIMITATIONS),
    (A.RUNNING, A.FAILED),
    (A.RUNNING, A.STOP_REQUESTED),
    (A.RUNNING, A.INTERRUPTED),
    (A.WAITING_FOR_APPROVAL, A.RUNNING),
    (A.WAITING_FOR_APPROVAL, A.STOP_REQUESTED),
    (A.WAITING_FOR_APPROVAL, A.INTERRUPTED),
    (A.WAITING_FOR_DEPENDENCY, A.RUNNING),
    (A.WAITING_FOR_DEPENDENCY, A.STOP_REQUESTED),
    (A.WAITING_FOR_DEPENDENCY, A.INTERRUPTED),
    (A.STOP_REQUESTED, A.STOPPING),
    (A.STOPPING, A.STOPPED),
    (A.STOPPED, A.QUEUED),
    (A.INTERRUPTED, A.QUEUED),
    (A.FAILED, A.QUEUED),
}


def test_thirteen_states_and_table_matches_design() -> None:
    assert len(A) == 13
    table = {(s, d) for s, ds in ASSESSMENT_TRANSITIONS.items() for d in ds}
    assert table == EXPECTED_ALLOWED
    assert all(not ASSESSMENT_TRANSITIONS[t] for t in TERMINAL_STATES)
    assert all(ASSESSMENT_TRANSITIONS[r] == {A.QUEUED} for r in RESUMABLE_STATES)


@pytest.fixture
def assessment(engine: controller.Engine, target: str) -> str:
    row, _ = controller.create_assessment(engine, target, "quick", simulate=True, idempotency_key="fsm")
    return str(row["id"])


def _force_state(engine: controller.Engine, aid: str, state: AssessmentState) -> None:
    conn = engine.conn()
    with write_tx(conn):
        conn.execute("UPDATE assessments SET state=? WHERE id=?", (state.value, aid))
    conn.close()


def test_exhaustive_transitions(engine: controller.Engine, assessment: str) -> None:
    allowed_ok = rejected_ok = 0
    for src, dst in ALL_PAIRS:
        _force_state(engine, assessment, src)
        conn = engine.conn()
        before = conn.execute("SELECT count(*) FROM state_transitions WHERE assessment_id=?", (assessment,)).fetchone()[
            0
        ]
        if (src, dst) in EXPECTED_ALLOWED:
            assert repo.transition_assessment(conn, assessment, dst, reason="t", actor="test") == src
            assert repo.get_assessment(conn, assessment)["state"] == dst.value
            after = conn.execute(
                "SELECT count(*) FROM state_transitions WHERE assessment_id=?", (assessment,)
            ).fetchone()[0]
            assert after == before + 1
            allowed_ok += 1
        else:
            with pytest.raises(InvalidTransition):
                repo.transition_assessment(conn, assessment, dst, reason="t", actor="test")
            assert repo.get_assessment(conn, assessment)["state"] == src.value  # unchanged
            after = conn.execute(
                "SELECT count(*) FROM state_transitions WHERE assessment_id=?", (assessment,)
            ).fetchone()[0]
            assert after == before  # no history for rejected transitions
            rejected_ok += 1
        conn.close()
    assert allowed_ok == len(EXPECTED_ALLOWED) == 27
    assert rejected_ok == 169 - 27


def test_transition_history_is_auditable(engine: controller.Engine, assessment: str) -> None:
    conn = engine.conn()
    repo.transition_assessment(conn, assessment, A.QUEUED, reason="start", actor="unit-test")
    hist = conn.execute(
        "SELECT from_state, to_state, actor, reason FROM state_transitions WHERE assessment_id=? ORDER BY id",
        (assessment,),
    ).fetchall()
    assert [tuple(h) for h in hist] == [
        (None, "CREATED", "cli", "created"),
        ("CREATED", "QUEUED", "unit-test", "start"),
    ]
    states = [e["payload"]["to"] for e in repo.list_events(conn, assessment) if e["type"] == "state"]
    assert states == ["CREATED", "QUEUED"]
    conn.close()


def test_epoch_fencing_rejects_stale_runner(engine: controller.Engine, assessment: str) -> None:
    conn = engine.conn()
    repo.transition_assessment(conn, assessment, A.QUEUED, reason="s", actor="t", extra_updates={"run_epoch": 2})
    with pytest.raises(Conflict, match="stale"):
        repo.transition_assessment(conn, assessment, A.PREPARING, reason="old", actor="runner", expected_epoch=1)
    assert (
        repo.transition_assessment(conn, assessment, A.PREPARING, reason="new", actor="runner", expected_epoch=2)
        == A.QUEUED
    )
    with pytest.raises(Conflict):
        repo.assert_epoch(conn, assessment, 1)
    conn.close()


def test_expected_from_guard(engine: controller.Engine, assessment: str) -> None:
    conn = engine.conn()
    with pytest.raises(InvalidTransition, match="expected"):
        repo.transition_assessment(conn, assessment, A.QUEUED, reason="x", actor="t", expected_from=[A.STOPPED])
    conn.close()


def test_sub_state_tables_are_complete() -> None:
    assert set(PHASE_TRANSITIONS) == set(PhaseState)
    assert set(WORK_UNIT_TRANSITIONS) == set(WorkUnitState)
    assert set(WORKER_TRANSITIONS) == set(WorkerState)
    # Worker existence (ACTIVE) can never transition back to STARTING; exits are final.
    assert all(not WORKER_TRANSITIONS[s] for s in WorkerState if s not in (WorkerState.STARTING, WorkerState.ACTIVE))
    # Interrupted work is distinguishable from completed work and is never "succeeded".
    assert WorkUnitState.INTERRUPTED != WorkUnitState.SUCCEEDED
    assert WorkUnitState.SUCCEEDED not in WORK_UNIT_TRANSITIONS[WorkUnitState.INTERRUPTED]
    assert PhaseState.SUCCEEDED not in PHASE_TRANSITIONS[PhaseState.FAILED]
