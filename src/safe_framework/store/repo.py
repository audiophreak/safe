"""State-store operations shared by the controller, runner and service.

All assessment state changes go through :func:`transition_assessment`, the single enforcement
point for the transition table (LC-01) and for *epoch fencing*: every runner carries the
``run_epoch`` it was started for, and a stale runner (superseded by a resume) can no longer change
state or commit work.
"""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, nullcontext
from typing import Any

from safe_framework.engine.states import (
    ASSESSMENT_TRANSITIONS,
    AssessmentState,
    WorkUnitState,
)
from safe_framework.errors import Conflict, InvalidTransition, NotFound
from safe_framework.redaction import redact
from safe_framework.store.db import columns, write_tx
from safe_framework.timeutil import now_iso

EVENT_TYPES = frozenset(
    {
        "state",
        "phase",
        "work_unit",
        "worker_start",
        "worker_exit",
        "progress",
        "heartbeat",
        "log",
        "warning",
        "error",
        "resource",
        "model_usage",
        "checkpoint",
        "reconciliation",
        "cleanup",
        "supervision",
        "service",
        "ai",
        "security",
        "dynamic",
        "approval",
        "runtime",
        "settings",
        "governance",
    }
)
MAX_PAYLOAD_BYTES = 16 * 1024


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:20]}"


@contextmanager
def tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Join the caller's transaction or open a new ``BEGIN IMMEDIATE`` one."""
    cm = nullcontext(conn) if conn.in_transaction else write_tx(conn)
    with cm:
        yield conn


def dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def append_event(
    conn: sqlite3.Connection,
    assessment_id: str | None,
    type_: str,
    payload: dict[str, Any] | None = None,
    *,
    level: str = "info",
    phase_execution_id: str | None = None,
    worker_id: str | None = None,
) -> int:
    """Append a redacted event and return its sequence number (monotonic, durable)."""
    if type_ not in EVENT_TYPES:
        raise ValueError(f"unknown event type {type_!r}")
    body = dumps(redact(payload or {}))
    if len(body.encode()) > MAX_PAYLOAD_BYTES:
        body = dumps({"truncated": True, "original_bytes": len(body.encode())})
    with tx(conn):
        cur = conn.execute(
            "INSERT INTO events(assessment_id, phase_execution_id, worker_id, type, level, created_at, mono_ns,"
            " payload_json) VALUES (?,?,?,?,?,?,?,?)",
            (assessment_id, phase_execution_id, worker_id, type_, level, now_iso(), time.monotonic_ns(), body),
        )
        return int(cur.lastrowid or 0)


def event_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "seq": row["seq"],
        "assessment_id": row["assessment_id"],
        "phase_execution_id": row["phase_execution_id"],
        "worker_id": row["worker_id"],
        "type": row["type"],
        "level": row["level"],
        "created_at": row["created_at"],
        "payload": json.loads(row["payload_json"]),
    }


def list_events(
    conn: sqlite3.Connection, assessment_id: str | None, *, after: int = 0, limit: int = 500
) -> list[dict[str, Any]]:
    limit = max(1, min(limit, 5000))
    if assessment_id is None:
        rows = conn.execute("SELECT * FROM events WHERE seq > ? ORDER BY seq LIMIT ?", (after, limit)).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM events WHERE assessment_id = ? AND seq > ? ORDER BY seq LIMIT ?",
            (assessment_id, after, limit),
        ).fetchall()
    return [event_row_to_dict(r) for r in rows]


def get_assessment(conn: sqlite3.Connection, assessment_id: str) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
    if row is None:
        raise NotFound(f"assessment not found: {assessment_id}")
    return row  # type: ignore[no-any-return]


TERMINALISH = {
    AssessmentState.COMPLETED,
    AssessmentState.COMPLETED_WITH_LIMITATIONS,
    AssessmentState.FAILED,
    AssessmentState.STOPPED,
    AssessmentState.INTERRUPTED,
}


def transition_assessment(
    conn: sqlite3.Connection,
    assessment_id: str,
    to: AssessmentState,
    *,
    reason: str,
    actor: str,
    expected_epoch: int | None = None,
    expected_from: Sequence[AssessmentState] | None = None,
    extra_updates: dict[str, Any] | None = None,
) -> AssessmentState:
    """Atomically move an assessment to ``to``; returns the previous state.

    Raises :class:`InvalidTransition` for transitions outside the table (or outside
    ``expected_from``) and :class:`Conflict` when ``expected_epoch`` is stale.
    """
    with tx(conn):
        row = get_assessment(conn, assessment_id)
        src = AssessmentState(row["state"])
        epoch = int(row["run_epoch"])
        if expected_epoch is not None and epoch != expected_epoch:
            raise Conflict(
                f"stale runner epoch {expected_epoch} (current {epoch}); refusing state change",
                code="stale_epoch",
            )
        if expected_from is not None and src not in expected_from:
            raise InvalidTransition(
                f"assessment is {src.value}; expected one of {', '.join(s.value for s in expected_from)}"
            )
        if to not in ASSESSMENT_TRANSITIONS[src]:
            raise InvalidTransition(f"transition {src.value} -> {to.value} is not allowed")
        now = now_iso()
        sets: dict[str, Any] = {"state": to.value, "state_reason": reason[:500], "updated_at": now}
        if to == AssessmentState.PREPARING and row["started_at"] is None:
            sets["started_at"] = now
        if to in TERMINALISH:
            sets["finished_at"] = now
        if to == AssessmentState.QUEUED:
            sets["finished_at"] = None
        sets.update(extra_updates or {})
        cols = ", ".join(f"{k} = ?" for k in columns(sets))
        conn.execute(f"UPDATE assessments SET {cols} WHERE id = ?", (*sets.values(), assessment_id))  # noqa: S608
        conn.execute(
            "INSERT INTO state_transitions(assessment_id, from_state, to_state, reason, actor, run_epoch, created_at)"
            " VALUES (?,?,?,?,?,?,?)",
            (assessment_id, src.value, to.value, reason[:500], actor, int(sets.get("run_epoch", epoch)), now),
        )
        append_event(
            conn,
            assessment_id,
            "state",
            {
                "from": src.value,
                "to": to.value,
                "reason": reason,
                "actor": actor,
                "run_epoch": int(sets.get("run_epoch", epoch)),
            },
            level="error" if to == AssessmentState.FAILED else "info",
        )
        return src


def assert_epoch(conn: sqlite3.Connection, assessment_id: str, epoch: int) -> sqlite3.Row:
    row = get_assessment(conn, assessment_id)
    if int(row["run_epoch"]) != epoch:
        raise Conflict("stale runner epoch; refusing to commit work", code="stale_epoch")
    return row


def unit_counts(conn: sqlite3.Connection, assessment_id: str) -> dict[str, int]:
    out = {s.value: 0 for s in WorkUnitState}
    for r in conn.execute(
        "SELECT state, count(*) AS n FROM work_units WHERE assessment_id = ? GROUP BY state", (assessment_id,)
    ):
        out[r["state"]] = int(r["n"])
    return out


def write_checkpoint(conn: sqlite3.Connection, assessment_id: str, epoch: int, reason: str) -> int:
    """Record which work units are complete and which are not (inside the caller's transaction)."""
    with tx(conn):
        row = get_assessment(conn, assessment_id)
        units = conn.execute(
            "SELECT phase_key, unit_key, state, result_sha256 FROM work_units WHERE assessment_id = ?"
            " ORDER BY phase_key, ordinal",
            (assessment_id,),
        ).fetchall()
        completed = [
            {"phase": u["phase_key"], "unit": u["unit_key"], "result_sha256": u["result_sha256"]}
            for u in units
            if u["state"] == WorkUnitState.SUCCEEDED.value
        ]
        incomplete = [
            {"phase": u["phase_key"], "unit": u["unit_key"], "state": u["state"]}
            for u in units
            if u["state"] != WorkUnitState.SUCCEEDED.value
        ]
        cur = conn.execute(
            "INSERT INTO checkpoints(assessment_id, run_epoch, reason, completed_units_json, incomplete_units_json,"
            " snapshot_sha256, manifest_sha256, config_sha256, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (
                assessment_id,
                epoch,
                reason,
                dumps(completed),
                dumps(incomplete),
                row["snapshot_sha256"],
                row["manifest_sha256"],
                row["config_sha256"],
                now_iso(),
            ),
        )
        cid = int(cur.lastrowid or 0)
        append_event(
            conn,
            assessment_id,
            "checkpoint",
            {"checkpoint_id": cid, "reason": reason, "completed": len(completed), "incomplete": len(incomplete)},
            level="debug",
        )
        return cid


def latest_checkpoint(conn: sqlite3.Connection, assessment_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM checkpoints WHERE assessment_id = ? ORDER BY id DESC LIMIT 1", (assessment_id,)
    ).fetchone()
    if row is None:
        return None
    return {
        "id": row["id"],
        "run_epoch": row["run_epoch"],
        "reason": row["reason"],
        "completed": json.loads(row["completed_units_json"]),
        "incomplete": json.loads(row["incomplete_units_json"]),
        "snapshot_sha256": row["snapshot_sha256"],
        "manifest_sha256": row["manifest_sha256"],
        "config_sha256": row["config_sha256"],
        "created_at": row["created_at"],
    }
