"""Persistent per-action approvals (APR-01…13, AC-M5-10/11/12/19).

The M2 models (:mod:`safe_framework.schemas.approvals`) define the binding tuple and the pure
execution-start check. This module makes them durable and enforces them:

* A **request** binds the exact procedure (operation + parameters), the target's immutable runtime
  identity, the environment class, the manifest hash, the policy, the resource limits, the data
  modification, the identities and the destinations. It also carries an expiry and a single-use
  nonce.
* **Decisions** come only from authenticated owner channels: the CLI on the owner's machine
  (``cli_tty``) or an API console session (``console_session``). Approving requires a typed
  confirmation of the binding hash prefix. The other decisions are report-only, deny,
  stop-assessment and revoke.
* **Execution** re-evaluates the complete authorization immediately before starting:
  - it recomputes the binding from the *current* state; any change voids the approval
    (SUPERSEDED) and creates a new request;
  - expiry, revocation, nonce, run epoch, assessment and use count are checked;
  - the use is recorded atomically with the action entering RUNNING (no replay).
* Revocation during an execution stops it at the next checkpoint.
* Report-only, denied and expired requests keep the finding and its evidence; the decision is
  recorded on the finding.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any

from safe_framework.errors import Conflict, InvalidTransition, NotFound, ValidationFailed
from safe_framework.schemas.approvals import (
    ApprovalDecision,
    ApprovalRequest,
    ApprovalState,
    BoundTarget,
    DecisionKind,
    ExecutionUse,
    ProcedureSpec,
    Proposer,
    RequiredPermissions,
    ResourceLimits,
    evaluate_execution_start,
    may_continue_execution,
)
from safe_framework.schemas.common import DataModification, EnvironmentClass, OperationRiskClass, PolicyLevel
from safe_framework.store import repo
from safe_framework.store.db import write_tx
from safe_framework.timeutil import now_iso

OPEN_STATES = (ApprovalState.PENDING.value, ApprovalState.APPROVED.value)


def build_request(
    *,
    approval_id: str,
    assessment_id: str,
    run_epoch: int,
    finding_id: str,
    evidence_ids: list[str],
    severity: str,
    operation: str,
    parameters: dict[str, Any],
    capability: Any,
    policy: PolicyLevel,
    target_identity_id: str,
    immutable_identity: str,
    environment_class: EnvironmentClass,
    manifest_sha256: str,
    limits: ResourceLimits,
    destinations: tuple[str, ...],
    identities: tuple[str, ...],
    expires_in: int,
    max_executions: int,
    proposer: Proposer,
    hypothesis: str,
    now: datetime,
) -> ApprovalRequest:
    proc = ProcedureSpec(
        adapter="safe.dynamic",
        adapter_version="1",
        operation=operation.replace(".", "-"),
        parameters=parameters,
        payload_class=operation.split(".", maxsplit=1)[0],
        steps=(f"run {operation} once against the verified replica", "record evidence"),
        requires_clean_state=True,
    )
    target = BoundTarget(
        target_identity_id=target_identity_id,
        immutable_identity=immutable_identity,
        environment_class=environment_class,
    )
    perms = RequiredPermissions(
        capability=capability, policy_level=policy, identities_used=identities, destinations=destinations
    )
    fields: dict[str, Any] = {
        "approval_id": approval_id,
        "assessment_id": assessment_id,
        "run_epoch": run_epoch,
        "finding_id": finding_id,
        "evidence_ids": tuple(evidence_ids),
        "preliminary_severity": severity.upper(),
        "confidence": "MEDIUM",
        "confidence_rationale": f"engine assertion on runtime evidence; hypothesis: {hypothesis}"[:1000],
        "procedure": proc,
        "procedure_sha256": proc.sha256(),
        "target": target,
        "required_permissions": perms,
        "operation_risk_class": OperationRiskClass.R3_VALIDATE,
        "expected_effects": ("one request reads synthetic data or reaches SAFE's internal canary",),
        "potential_side_effects": ("target logs record the request; no data is modified",),
        "data_modification": DataModification.NONE,
        "resource_limits": limits,
        "max_executions": max_executions,
        "expires_at": now + timedelta(seconds=expires_in),
        "not_covered": ("production applicability",),
        "manifest_sha256": manifest_sha256,
        "policy": policy,
        "proposer": proposer,
        "nonce": secrets.token_hex(16),
        "created_at": now,
    }
    draft = ApprovalRequest.model_construct(**fields, binding_sha256="0" * 64)
    fields["binding_sha256"] = draft.binding().sha256()
    return ApprovalRequest.model_validate(fields)


def persist_request(conn: sqlite3.Connection, req: ApprovalRequest, *, session_id: str, action_id: str) -> None:
    with repo.tx(conn):
        conn.execute(
            "INSERT INTO approval_requests(id, session_id, assessment_id, finding_id, action_id, request_json,"
            " binding_sha256, nonce, state, expires_at, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                req.approval_id,
                session_id,
                req.assessment_id,
                req.finding_id,
                action_id,
                req.model_dump_json(),
                req.binding_sha256,
                req.nonce,
                ApprovalState.PENDING.value,
                req.expires_at.isoformat(),
                now_iso(),
                now_iso(),
            ),
        )
        repo.append_event(
            conn,
            req.assessment_id,
            "approval",
            {
                "approval_id": req.approval_id,
                "state": "PENDING",
                "finding_id": req.finding_id,
                "operation": req.procedure.operation,
                "policy": req.policy.value,
                "binding_sha256": req.binding_sha256,
                "expires_at": req.expires_at.isoformat(),
            },
        )


def load(conn: sqlite3.Connection, approval_id: str) -> tuple[sqlite3.Row, ApprovalRequest]:
    row: sqlite3.Row | None = conn.execute("SELECT * FROM approval_requests WHERE id=?", (approval_id,)).fetchone()
    if row is None:
        raise NotFound("approval request not found")
    return row, ApprovalRequest.model_validate_json(row["request_json"])


def decisions(conn: sqlite3.Connection, approval_id: str) -> list[ApprovalDecision]:
    return [
        ApprovalDecision.model_validate_json(r["decision_json"])
        for r in conn.execute(
            "SELECT decision_json FROM approval_decisions WHERE approval_id=? ORDER BY id", (approval_id,)
        )
    ]


def uses(conn: sqlite3.Connection, approval_id: str) -> list[ExecutionUse]:
    out = []
    for r in conn.execute("SELECT * FROM approval_uses WHERE approval_id=? ORDER BY id", (approval_id,)):
        out.append(
            ExecutionUse(
                approval_id=r["approval_id"],
                nonce=r["nonce"],
                assessment_id=conn.execute(
                    "SELECT assessment_id FROM approval_requests WHERE id=?", (approval_id,)
                ).fetchone()[0],
                run_epoch=r["run_epoch"],
                binding_sha256=r["binding_sha256"],
                started_at=datetime.fromisoformat(r["started_at"]),
            )
        )
    return out


def set_state(
    conn: sqlite3.Connection, approval_id: str, state: ApprovalState, *, reason: str, superseded_by: str | None = None
) -> None:
    with repo.tx(conn):
        row = conn.execute("SELECT assessment_id, state FROM approval_requests WHERE id=?", (approval_id,)).fetchone()
        conn.execute(
            "UPDATE approval_requests SET state=?, superseded_by=coalesce(?, superseded_by), updated_at=? WHERE id=?",
            (state.value, superseded_by, now_iso(), approval_id),
        )
        repo.append_event(
            conn,
            row["assessment_id"],
            "approval",
            {"approval_id": approval_id, "from": row["state"], "state": state.value, "reason": reason},
        )


def expire_due(conn: sqlite3.Connection, *, now: datetime | None = None) -> list[str]:
    now = now or datetime.now(UTC)
    expired = []
    for r in conn.execute("SELECT id, expires_at FROM approval_requests WHERE state IN ('PENDING','APPROVED')"):
        if datetime.fromisoformat(r["expires_at"]) <= now:
            expired.append(r["id"])
    for aid in expired:
        set_state(conn, aid, ApprovalState.EXPIRED, reason="expired before execution")
    return expired


def decide(
    conn: sqlite3.Connection,
    approval_id: str,
    decision: DecisionKind,
    *,
    channel: str,
    principal_id: str,
    confirm: str | None = None,
    note: str = "",
    actor: str,
) -> ApprovalState:
    """Record an owner decision from an authenticated channel."""
    expire_due(conn)
    row, req = load(conn, approval_id)
    state = ApprovalState(row["state"])
    if decision is DecisionKind.REVOKE:
        if state not in (ApprovalState.APPROVED, ApprovalState.EXECUTING, ApprovalState.PENDING):
            raise InvalidTransition(f"approval is {state.value}; nothing to revoke")
    elif state is not ApprovalState.PENDING:
        raise InvalidTransition(f"approval is {state.value}; only pending requests can be decided")
    typed = confirm is not None and confirm == req.binding_sha256[:12]
    if decision is DecisionKind.APPROVE and not typed:
        raise ValidationFailed(
            "approving requires typing the first 12 characters of the binding hash "
            f"(--confirm {req.binding_sha256[:4]}…)"
        )
    dec = ApprovalDecision(
        approval_id=approval_id,
        decision=decision,
        channel=channel,  # type: ignore[arg-type]
        session_id_sha256=hashlib.sha256(principal_id.encode()).hexdigest(),
        typed_confirmation=typed,
        binding_sha256=req.binding_sha256,
        note=note[:1000],
        decided_at=datetime.now(UTC),
    )
    new = {
        DecisionKind.APPROVE: ApprovalState.APPROVED,
        DecisionKind.REPORT_ONLY: ApprovalState.DECLINED_REPORT_ONLY,
        DecisionKind.DENY: ApprovalState.DENIED,
        DecisionKind.STOP_ASSESSMENT: ApprovalState.DENIED,
        DecisionKind.REVOKE: ApprovalState.REVOKED,
    }[decision]
    with write_tx(conn):
        conn.execute(
            "INSERT INTO approval_decisions(approval_id, decision_json, decision, actor, created_at)"
            " VALUES (?,?,?,?,?)",
            (approval_id, dec.model_dump_json(), decision.value, actor, now_iso()),
        )
        set_state(conn, approval_id, new, reason=f"{decision.value} by {actor} via {channel}")
        if decision in (DecisionKind.REPORT_ONLY, DecisionKind.DENY, DecisionKind.STOP_ASSESSMENT):
            vstate = "DECLINED_REPORT_ONLY" if decision is DecisionKind.REPORT_ONLY else "DENIED"
            conn.execute(
                "UPDATE dynamic_findings SET validation_state=?, decision_note=?, updated_at=?"
                " WHERE session_id=? AND stable_id=?",
                (vstate, f"{decision.value} by {actor}: {note}"[:500], now_iso(), row["session_id"], req.finding_id),
            )
            conn.execute(
                "UPDATE dynamic_actions SET state='SKIPPED', error=? WHERE id=? AND state='BLOCKED_APPROVAL'",
                (f"owner decision: {decision.value}", row["action_id"]),
            )
        if decision is DecisionKind.STOP_ASSESSMENT:
            conn.execute("UPDATE dynamic_sessions SET cancel_requested_at=? WHERE id=?", (now_iso(), row["session_id"]))
        if decision is DecisionKind.APPROVE:
            conn.execute(
                "UPDATE dynamic_findings SET validation_state='APPROVED', updated_at=? WHERE session_id=?"
                " AND stable_id=?",
                (now_iso(), row["session_id"], req.finding_id),
            )
    return new


def start_execution(
    conn: sqlite3.Connection,
    approval_id: str,
    *,
    recomputed_binding_sha256: str,
    assessment_id: str,
    run_epoch: int,
    nonce: str,
    action_id: str,
) -> tuple[bool, str]:
    """Evaluate and, if allowed, consume one use in the same transaction (APR-12). Returns (allowed, reason)."""
    with write_tx(conn):
        row, req = load(conn, approval_id)
        check = evaluate_execution_start(
            req,
            decisions(conn, approval_id),
            uses(conn, approval_id),
            now=datetime.now(UTC),
            recomputed_binding_sha256=recomputed_binding_sha256,
            assessment_id=assessment_id,
            run_epoch=run_epoch,
            nonce=nonce,
        )
        if not check.allowed:
            if check.resulting_state is not None and row["state"] != check.resulting_state.value:
                set_state(conn, approval_id, check.resulting_state, reason=f"execution refused: {check.refusal}")
            if check.security_event:
                repo.append_event(
                    conn,
                    row["assessment_id"],
                    "security",
                    {
                        "message": check.security_event,
                        "approval_id": approval_id,
                        "refusal": check.refusal.value if check.refusal else None,
                    },
                    level="warning",
                )
            return False, check.refusal.value if check.refusal else "refused"
        conn.execute(
            "INSERT INTO approval_uses(approval_id, nonce, action_id, binding_sha256, run_epoch, started_at)"
            " VALUES (?,?,?,?,?,?)",
            (approval_id, nonce, action_id, req.binding_sha256, run_epoch, datetime.now(UTC).isoformat()),
        )
        set_state(conn, approval_id, ApprovalState.EXECUTING, reason="execution started (use recorded)")
    return True, "allowed"


def still_authorized(conn: sqlite3.Connection, approval_id: str) -> bool:
    _, req = load(conn, approval_id)
    return may_continue_execution(req, decisions(conn, approval_id), now=datetime.now(UTC))


def list_requests(
    conn: sqlite3.Connection, *, session_id: str | None = None, state: str | None = None
) -> list[dict[str, Any]]:
    expire_due(conn)
    q = "SELECT * FROM approval_requests WHERE 1=1"
    args: list[Any] = []
    if session_id:
        q += " AND session_id=?"
        args.append(session_id)
    if state:
        q += " AND state=?"
        args.append(state)
    out = []
    for r in conn.execute(q + " ORDER BY created_at", args):
        req = ApprovalRequest.model_validate_json(r["request_json"])
        out.append(
            {
                "approval_id": r["id"],
                "session_id": r["session_id"],
                "state": r["state"],
                "finding_id": r["finding_id"],
                "action_id": r["action_id"],
                "assessment_id": req.assessment_id,
                "operation": req.procedure.operation,
                "parameters": req.procedure.parameters,
                "steps": list(req.procedure.steps),
                "payload_class": req.procedure.payload_class,
                "policy": req.policy.value,
                "risk_class": req.operation_risk_class.value,
                "preliminary_severity": req.preliminary_severity,
                "confidence": req.confidence,
                "confidence_rationale": req.confidence_rationale,
                "evidence_ids": list(req.evidence_ids),
                "destinations": list(req.required_permissions.destinations),
                "identities_used": list(req.required_permissions.identities_used),
                "not_covered": list(req.not_covered),
                "manifest_sha256": req.manifest_sha256,
                "max_executions": req.max_executions,
                "created_at": req.created_at.isoformat(),
                "target_identity": req.target.immutable_identity,
                "environment_class": req.target.environment_class.value,
                "expected_effects": list(req.expected_effects),
                "potential_side_effects": list(req.potential_side_effects),
                "data_modification": req.data_modification.value,
                "resource_limits": req.resource_limits.model_dump(),
                "expires_at": req.expires_at.isoformat(),
                "binding_sha256": r["binding_sha256"],
                "confirm_with": r["binding_sha256"][:12],
                "superseded_by": r["superseded_by"],
                "proposer": req.proposer.model_dump(),
                "decisions": [
                    json.loads(d["decision_json"]) | {"actor": d["actor"]}
                    for d in conn.execute(
                        "SELECT decision_json, actor FROM approval_decisions WHERE approval_id=? ORDER BY id",
                        (r["id"],),
                    )
                ],
            }
        )
    return out


def require_open(conn: sqlite3.Connection, approval_id: str) -> None:
    row, _ = load(conn, approval_id)
    if row["state"] not in OPEN_STATES:
        raise Conflict(f"approval is {row['state']}")
