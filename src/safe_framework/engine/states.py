"""Assessment, phase, work-unit and worker states and their legal transitions (LC-01, LC-02).

The assessment transition table is the single source of truth; it is enforced in exactly one
function (:func:`safe_framework.store.repo.transition_assessment`) and tested exhaustively over
all 13 × 13 state pairs.
"""

from __future__ import annotations

from enum import StrEnum


class AssessmentState(StrEnum):
    CREATED = "CREATED"
    QUEUED = "QUEUED"
    PREPARING = "PREPARING"
    RUNNING = "RUNNING"
    WAITING_FOR_APPROVAL = "WAITING_FOR_APPROVAL"
    WAITING_FOR_DEPENDENCY = "WAITING_FOR_DEPENDENCY"
    COMPLETED = "COMPLETED"
    COMPLETED_WITH_LIMITATIONS = "COMPLETED_WITH_LIMITATIONS"
    FAILED = "FAILED"
    STOP_REQUESTED = "STOP_REQUESTED"
    STOPPING = "STOPPING"
    STOPPED = "STOPPED"
    INTERRUPTED = "INTERRUPTED"


A = AssessmentState

ASSESSMENT_TRANSITIONS: dict[AssessmentState, frozenset[AssessmentState]] = {
    A.CREATED: frozenset({A.QUEUED}),
    # QUEUED -> FAILED (runner could not be spawned) and QUEUED -> INTERRUPTED (runner vanished
    # before claiming the assessment) are M1 additions to the M0 diagram (see ADR-0013).
    A.QUEUED: frozenset({A.PREPARING, A.STOP_REQUESTED, A.FAILED, A.INTERRUPTED}),
    A.PREPARING: frozenset({A.RUNNING, A.FAILED, A.STOP_REQUESTED, A.INTERRUPTED}),
    A.RUNNING: frozenset(
        {
            A.WAITING_FOR_APPROVAL,
            A.WAITING_FOR_DEPENDENCY,
            A.COMPLETED,
            A.COMPLETED_WITH_LIMITATIONS,
            A.FAILED,
            A.STOP_REQUESTED,
            A.INTERRUPTED,
        }
    ),
    A.WAITING_FOR_APPROVAL: frozenset({A.RUNNING, A.STOP_REQUESTED, A.INTERRUPTED}),
    A.WAITING_FOR_DEPENDENCY: frozenset({A.RUNNING, A.STOP_REQUESTED, A.INTERRUPTED}),
    A.STOP_REQUESTED: frozenset({A.STOPPING}),
    A.STOPPING: frozenset({A.STOPPED}),
    A.STOPPED: frozenset({A.QUEUED}),
    A.INTERRUPTED: frozenset({A.QUEUED}),
    A.FAILED: frozenset({A.QUEUED}),
    A.COMPLETED: frozenset(),
    A.COMPLETED_WITH_LIMITATIONS: frozenset(),
}

TERMINAL_STATES = frozenset({A.COMPLETED, A.COMPLETED_WITH_LIMITATIONS})
RESUMABLE_STATES = frozenset({A.STOPPED, A.INTERRUPTED, A.FAILED})
STOPPABLE_STATES = frozenset({A.QUEUED, A.PREPARING, A.RUNNING, A.WAITING_FOR_APPROVAL, A.WAITING_FOR_DEPENDENCY})
STOP_IN_PROGRESS = frozenset({A.STOP_REQUESTED, A.STOPPING})
# States in which a runner process is expected to exist (or to be starting, for QUEUED).
RUNNER_EXPECTED_STATES = STOPPABLE_STATES | STOP_IN_PROGRESS
# States that count against concurrency limits.
ACTIVE_STATES = RUNNER_EXPECTED_STATES
# States after which no further work may be dispatched (LC-08).
NO_DISPATCH_STATES = STOP_IN_PROGRESS | frozenset({A.STOPPED, A.INTERRUPTED, A.FAILED}) | TERMINAL_STATES


def is_allowed(src: AssessmentState, dst: AssessmentState) -> bool:
    return dst in ASSESSMENT_TRANSITIONS[src]


class PhaseState(StrEnum):
    PENDING = "PENDING"
    READY = "READY"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    SUCCEEDED_WITH_GAPS = "SUCCEEDED_WITH_GAPS"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    CANCELLED = "CANCELLED"
    INTERRUPTED = "INTERRUPTED"  # M1 addition: execution ended by runner loss (ADR-0013)
    BLOCKED_APPROVAL = "BLOCKED_APPROVAL"
    BLOCKED_DEPENDENCY = "BLOCKED_DEPENDENCY"


P = PhaseState
PHASE_TRANSITIONS: dict[PhaseState, frozenset[PhaseState]] = {
    P.PENDING: frozenset({P.READY, P.SKIPPED, P.CANCELLED, P.INTERRUPTED}),
    P.READY: frozenset({P.RUNNING, P.SKIPPED, P.CANCELLED, P.INTERRUPTED}),
    P.RUNNING: frozenset(
        {
            P.SUCCEEDED,
            P.SUCCEEDED_WITH_GAPS,
            P.FAILED,
            P.CANCELLED,
            P.INTERRUPTED,
            P.BLOCKED_APPROVAL,
            P.BLOCKED_DEPENDENCY,
        }
    ),
    P.BLOCKED_APPROVAL: frozenset({P.RUNNING, P.CANCELLED, P.INTERRUPTED}),
    P.BLOCKED_DEPENDENCY: frozenset({P.RUNNING, P.CANCELLED, P.INTERRUPTED}),
    P.SUCCEEDED: frozenset(),
    P.SUCCEEDED_WITH_GAPS: frozenset(),
    P.FAILED: frozenset(),
    P.SKIPPED: frozenset(),
    P.CANCELLED: frozenset(),
    P.INTERRUPTED: frozenset(),
}
PHASE_FINAL = frozenset(s for s, nxt in PHASE_TRANSITIONS.items() if not nxt)


class WorkUnitState(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    CANCELLED = "CANCELLED"
    INTERRUPTED = "INTERRUPTED"
    SKIPPED = "SKIPPED"


U = WorkUnitState
WORK_UNIT_TRANSITIONS: dict[WorkUnitState, frozenset[WorkUnitState]] = {
    U.PENDING: frozenset({U.RUNNING, U.SKIPPED, U.CANCELLED}),
    U.RUNNING: frozenset({U.SUCCEEDED, U.FAILED, U.TIMED_OUT, U.CANCELLED, U.INTERRUPTED, U.PENDING}),
    # Incomplete units return to PENDING when an assessment is resumed (re-run, never reused).
    U.FAILED: frozenset({U.PENDING}),
    U.TIMED_OUT: frozenset({U.PENDING}),
    U.CANCELLED: frozenset({U.PENDING}),
    U.INTERRUPTED: frozenset({U.PENDING}),
    U.SKIPPED: frozenset({U.PENDING}),
    U.SUCCEEDED: frozenset({U.PENDING}),  # only through explicit revalidation (snapshot changed)
}
UNIT_INCOMPLETE = frozenset({U.PENDING, U.RUNNING, U.CANCELLED, U.INTERRUPTED, U.TIMED_OUT, U.FAILED})


class WorkerState(StrEnum):
    STARTING = "STARTING"
    ACTIVE = "ACTIVE"
    EXITED_OK = "EXITED_OK"
    EXITED_ERROR = "EXITED_ERROR"
    TIMED_OUT = "TIMED_OUT"
    TERMINATED = "TERMINATED"
    KILLED = "KILLED"
    LOST = "LOST"


W = WorkerState
WORKER_TRANSITIONS: dict[WorkerState, frozenset[WorkerState]] = {
    W.STARTING: frozenset({W.ACTIVE, W.EXITED_OK, W.EXITED_ERROR, W.KILLED, W.TERMINATED, W.LOST}),
    W.ACTIVE: frozenset({W.EXITED_OK, W.EXITED_ERROR, W.TIMED_OUT, W.TERMINATED, W.KILLED, W.LOST}),
    W.EXITED_OK: frozenset(),
    W.EXITED_ERROR: frozenset(),
    W.TIMED_OUT: frozenset(),
    W.TERMINATED: frozenset(),
    W.KILLED: frozenset(),
    W.LOST: frozenset(),
}
WORKER_LIVE = frozenset({W.STARTING, W.ACTIVE})


class Depth(StrEnum):
    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"
