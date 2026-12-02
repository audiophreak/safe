"""Exploit-validation approvals and validation state (APR-01…13, EVD-08; ADR-0019).

The schema binds an approval to exactly one action. ``evaluate_execution_start`` is the pure
decision that M5 will apply in the same ``BEGIN IMMEDIATE`` transaction that records an execution:
it enforces binding, expiry at execution time, revocation, single-use nonces and the execution
counter. M2 implements no approval workflow and executes nothing.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, model_validator

from safe_framework.schemas.common import (
    AwareDatetime,
    DataModification,
    EntityId,
    EnvironmentClass,
    IsolationLevel,
    Name,
    OperationRiskClass,
    PolicyLevel,
    Sha256Hex,
    ShortText,
    StrictModel,
    sha256_of,
)
from safe_framework.schemas.policy import Capability, isolation_sufficient

MAX_APPROVAL_LIFETIME = timedelta(hours=24)


class ApprovalState(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    EXECUTING = "EXECUTING"
    EXECUTED = "EXECUTED"
    DECLINED_REPORT_ONLY = "DECLINED_REPORT_ONLY"
    DENIED = "DENIED"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"
    SUPERSEDED = "SUPERSEDED"
    CANCELLED = "CANCELLED"


class ValidationState(StrEnum):
    NOT_REQUESTED = "NOT_REQUESTED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    VALIDATING = "VALIDATING"
    VALIDATED = "VALIDATED"
    REFUTED = "REFUTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    DECLINED_REPORT_ONLY = "DECLINED_REPORT_ONLY"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"
    SUPERSEDED = "SUPERSEDED"
    CANCELLED = "CANCELLED"
    REVOKED = "REVOKED"


V = ValidationState
VALIDATION_TRANSITIONS: dict[ValidationState, frozenset[ValidationState]] = {
    V.NOT_REQUESTED: frozenset({V.AWAITING_APPROVAL}),
    V.AWAITING_APPROVAL: frozenset(
        {V.APPROVED, V.DECLINED_REPORT_ONLY, V.DENIED, V.EXPIRED, V.SUPERSEDED, V.CANCELLED}
    ),
    V.APPROVED: frozenset({V.VALIDATING, V.EXPIRED, V.SUPERSEDED, V.CANCELLED, V.REVOKED}),
    V.VALIDATING: frozenset({V.VALIDATED, V.REFUTED, V.INCONCLUSIVE, V.REVOKED, V.CANCELLED}),
    # A superseded request is replaced by a new request for the same finding.
    V.SUPERSEDED: frozenset({V.AWAITING_APPROVAL}),
    V.EXPIRED: frozenset({V.AWAITING_APPROVAL}),
    V.VALIDATED: frozenset(),
    V.REFUTED: frozenset(),
    V.INCONCLUSIVE: frozenset({V.AWAITING_APPROVAL}),
    V.DECLINED_REPORT_ONLY: frozenset(),
    V.DENIED: frozenset(),
    V.CANCELLED: frozenset(),
    V.REVOKED: frozenset(),
}


def validation_transition_allowed(src: ValidationState, dst: ValidationState) -> bool:
    return dst in VALIDATION_TRANSITIONS[src]


class ProcedureSpec(StrictModel):
    """Canonical action specification; its SHA-256 is part of the binding (APR-04)."""

    adapter: Name
    adapter_version: str = Field(min_length=1, max_length=40)
    operation: Name
    parameters: dict[str, Any] = Field(default_factory=dict)
    payload_class: Name
    steps: tuple[ShortText, ...] = Field(min_length=1)
    requires_clean_state: bool = True

    def sha256(self) -> str:
        return sha256_of(self.model_dump(mode="json"))


class BoundTarget(StrictModel):
    target_identity_id: EntityId
    immutable_identity: str = Field(min_length=16, max_length=200)  # digest / fingerprint / snapshot hash
    environment_class: EnvironmentClass
    isolation_level: IsolationLevel | None = None


class RequiredPermissions(StrictModel):
    capability: Capability
    policy_level: PolicyLevel
    identities_used: tuple[Name, ...] = ()
    destinations: tuple[str, ...] = ()


class ResourceLimits(StrictModel):
    max_requests: int = Field(ge=1, le=10_000)
    max_requests_per_second: float = Field(gt=0, le=50)
    max_duration_seconds: int = Field(ge=1, le=3600)
    max_payload_bytes: int = Field(ge=1, le=10 * 1024 * 1024)
    max_cpu_seconds: int | None = Field(default=None, ge=1, le=3600)
    max_memory_bytes: int | None = Field(default=None, ge=1024 * 1024)


class Proposer(StrictModel):
    kind: Literal["adapter", "model"]
    id: str = Field(min_length=1, max_length=120)
    version: str = Field(min_length=1, max_length=40)
    model_session_id_sha256: Sha256Hex | None = None
    requested_model: str | None = Field(default=None, max_length=80)
    effective_model: str | None = Field(default=None, max_length=80)

    @model_validator(mode="after")
    def _model_fields(self) -> Proposer:
        if self.kind == "model" and (self.model_session_id_sha256 is None or self.effective_model is None):
            raise ValueError("model proposals record the session and the effective model")
        return self


class BindingTuple(StrictModel):
    """APR-04: the exact authorization an approval grants."""

    procedure_sha256: Sha256Hex
    target_immutable_identity: str
    environment_class: EnvironmentClass
    manifest_sha256: Sha256Hex
    policy: PolicyLevel
    limits: ResourceLimits
    data_modification: DataModification
    identities_used: tuple[str, ...]
    destinations: tuple[str, ...]

    def sha256(self) -> str:
        return sha256_of(self.model_dump(mode="json"))


class ApprovalRequest(StrictModel):
    approval_id: EntityId
    assessment_id: EntityId
    run_epoch: int = Field(ge=0)
    finding_id: str = Field(pattern=r"^SAFE-[A-Z2-7]{16}$")
    evidence_ids: tuple[EntityId, ...] = Field(min_length=1)
    preliminary_severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    confidence: Literal["HIGH", "MEDIUM", "LOW"]
    confidence_rationale: str = Field(min_length=5, max_length=1000)
    procedure: ProcedureSpec
    procedure_sha256: Sha256Hex
    target: BoundTarget
    required_permissions: RequiredPermissions
    operation_risk_class: OperationRiskClass
    expected_effects: tuple[ShortText, ...] = Field(min_length=1)
    potential_side_effects: tuple[ShortText, ...] = Field(min_length=1)
    data_modification: DataModification
    resource_limits: ResourceLimits
    max_executions: int = Field(default=1, ge=1, le=5)
    expires_at: AwareDatetime
    not_covered: tuple[ShortText, ...] = ()
    manifest_sha256: Sha256Hex
    policy: PolicyLevel
    proposer: Proposer
    nonce: str = Field(pattern=r"^[0-9a-f]{32,64}$")
    binding_sha256: Sha256Hex
    created_at: AwareDatetime
    state: ApprovalState = ApprovalState.PENDING

    def binding(self) -> BindingTuple:
        return BindingTuple(
            procedure_sha256=self.procedure_sha256,
            target_immutable_identity=self.target.immutable_identity,
            environment_class=self.target.environment_class,
            manifest_sha256=self.manifest_sha256,
            policy=self.policy,
            limits=self.resource_limits,
            data_modification=self.data_modification,
            identities_used=self.required_permissions.identities_used,
            destinations=self.required_permissions.destinations,
        )

    @model_validator(mode="after")
    def _invariants(self) -> ApprovalRequest:
        if self.procedure.sha256() != self.procedure_sha256:
            raise ValueError("procedure_sha256 does not match the canonical procedure")
        if self.binding().sha256() != self.binding_sha256:
            raise ValueError("binding_sha256 does not match the binding tuple (APR-04)")
        if self.expires_at <= self.created_at:
            raise ValueError("expires_at must be after created_at")
        if self.expires_at - self.created_at > MAX_APPROVAL_LIFETIME:
            raise ValueError("approvals expire within 24 hours")
        if self.policy not in (PolicyLevel.P4, PolicyLevel.P5):
            raise ValueError("approval requests are for P4 validation (or P5 actions outside pre-authorized rules)")
        if self.required_permissions.policy_level is not self.policy:
            raise ValueError("required permission policy differs from the bound policy")
        if self.operation_risk_class is not OperationRiskClass.R3_VALIDATE:
            raise ValueError("exploit validation is operation risk class R3_validate")
        env = self.target.environment_class
        if env is EnvironmentClass.PRODUCTION:
            raise ValueError("production exploitation is disabled in v1 (POL-06); no approval can authorize it")
        if env is EnvironmentClass.STAGING and self.policy is PolicyLevel.P5:
            raise ValueError("P5 is not available on staging in v1")
        if env is EnvironmentClass.MACOS_NATIVE:
            if self.target.isolation_level is None:
                raise ValueError("macOS targets record their isolation level")
            if not isolation_sufficient(OperationRiskClass.R3_VALIDATE, self.target.isolation_level):
                raise ValueError("native macOS exploit validation requires a disposable VM (I3) (ISO-03)")
        if env is EnvironmentClass.STAGING and self.data_modification not in (
            DataModification.NONE,
            DataModification.TEST_DATA_ONLY,
        ):
            raise ValueError("staging validations may only touch test data")
        return self


class DecisionKind(StrEnum):
    APPROVE = "approve"
    REPORT_ONLY = "report_only"
    DENY = "deny"
    STOP_ASSESSMENT = "stop_assessment"
    REVOKE = "revoke"


class ApprovalDecision(StrictModel):
    """Append-only owner decision. Only authenticated owner channels exist (APR-07)."""

    approval_id: EntityId
    decision: DecisionKind
    channel: Literal["console_session", "cli_tty"]
    session_id_sha256: Sha256Hex
    typed_confirmation: bool = False
    binding_sha256: Sha256Hex
    note: str = Field(default="", max_length=1000)
    decided_at: AwareDatetime

    @model_validator(mode="after")
    def _confirm(self) -> ApprovalDecision:
        if self.decision is DecisionKind.APPROVE and not self.typed_confirmation:
            raise ValueError("approving a validation requires an explicit typed confirmation")
        return self


class ExecutionUse(StrictModel):
    """A consumed use of an approval, written atomically with the execution record (APR-12)."""

    approval_id: EntityId
    nonce: str
    assessment_id: EntityId
    run_epoch: int
    binding_sha256: Sha256Hex
    started_at: AwareDatetime


class ExecutionRefusal(StrEnum):
    NOT_APPROVED = "not_approved"
    REVOKED = "revoked"
    EXPIRED = "expired"
    BINDING_CHANGED = "binding_changed"
    NONCE_MISMATCH = "nonce_mismatch"
    REPLAY = "replay"
    OTHER_ASSESSMENT = "other_assessment"
    RUN_EPOCH_CHANGED = "run_epoch_changed"
    DECISION_BINDING_MISMATCH = "decision_binding_mismatch"


@dataclass(frozen=True)
class ExecutionCheck:
    allowed: bool
    refusal: ExecutionRefusal | None = None
    resulting_state: ApprovalState | None = None
    security_event: str | None = None


def evaluate_execution_start(
    request: ApprovalRequest,
    decisions: tuple[ApprovalDecision, ...] | list[ApprovalDecision],
    uses: tuple[ExecutionUse, ...] | list[ExecutionUse],
    *,
    now: datetime,
    recomputed_binding_sha256: str,
    assessment_id: str,
    run_epoch: int,
    nonce: str,
) -> ExecutionCheck:
    """Decide whether one execution of ``request`` may start now (APR-04…07, APR-11…13)."""
    mine = sorted((d for d in decisions if d.approval_id == request.approval_id), key=lambda d: d.decided_at)
    if any(d.decision is DecisionKind.REVOKE for d in mine):
        return ExecutionCheck(False, ExecutionRefusal.REVOKED, ApprovalState.REVOKED)
    final = next((d for d in reversed(mine) if d.decision is not DecisionKind.REVOKE), None)
    if final is None or final.decision is not DecisionKind.APPROVE:
        return ExecutionCheck(False, ExecutionRefusal.NOT_APPROVED)
    if final.binding_sha256 != request.binding_sha256:
        return ExecutionCheck(False, ExecutionRefusal.DECISION_BINDING_MISMATCH, ApprovalState.SUPERSEDED)
    if assessment_id != request.assessment_id:
        return ExecutionCheck(False, ExecutionRefusal.OTHER_ASSESSMENT, None, "approval_replay_refused")
    if run_epoch != request.run_epoch:
        return ExecutionCheck(False, ExecutionRefusal.RUN_EPOCH_CHANGED, ApprovalState.SUPERSEDED)
    if nonce != request.nonce:
        return ExecutionCheck(False, ExecutionRefusal.NONCE_MISMATCH, None, "approval_replay_refused")
    if now >= request.expires_at:
        return ExecutionCheck(False, ExecutionRefusal.EXPIRED, ApprovalState.EXPIRED)
    if recomputed_binding_sha256 != request.binding_sha256:
        return ExecutionCheck(False, ExecutionRefusal.BINDING_CHANGED, ApprovalState.SUPERSEDED)
    consumed = [u for u in uses if u.approval_id == request.approval_id or u.nonce == request.nonce]
    if len(consumed) >= request.max_executions:
        return ExecutionCheck(False, ExecutionRefusal.REPLAY, ApprovalState.EXECUTED, "approval_replay_refused")
    return ExecutionCheck(True, None, ApprovalState.EXECUTING)


def may_continue_execution(
    request: ApprovalRequest, decisions: tuple[ApprovalDecision, ...] | list[ApprovalDecision], *, now: datetime
) -> bool:
    """Checked at every engine checkpoint during an execution: a revocation stops it (APR-11).

    Expiry only gates the *start* of an execution; an execution already running finishes within its
    bound limits unless revoked.
    """
    return not any(d.approval_id == request.approval_id and d.decision is DecisionKind.REVOKE for d in decisions)
