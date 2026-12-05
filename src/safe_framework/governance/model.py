"""Evidence classes, versioned release policies and the deterministic release-gate evaluation (M7).

Pure functions over plain data: no database, no clock (``now`` is an input), no model output. The gate is the
same for the CLI, the console and every report format.

**Evidence classes** (never derived from model output; mapped from SAFE's engine-assigned statuses):

========================  ==========================================================================
``runtime_confirmed``     SAFE reproduced it against a replica under an approved action (M5 rules)
``source_confirmed``      a deterministic SAFE check confirmed it in the snapshot's source
``source_supported``      a model claim whose verified citation overlaps a deterministic scanner finding
``model_corroborated``    an independent model upheld a model claim. **Model agreement is not evidence**
``suspected``             a scanner observation, an uncorroborated model claim or an unconfirmed runtime
                          observation
``refuted``               runtime refuted, challenge rejected or invalid evidence (kept, never counted)
========================  ==========================================================================

Only *established* classes (policy, default ``runtime_confirmed`` and ``source_confirmed``) can make a
finding release-blocking. Everything else is unverified: it can withhold an unqualified GO, but SAFE never
reports it as a verified vulnerability.

**Decision precedence** (first match wins; every reason is still reported):

1. ``NOT_ASSESSED``: the assessment was simulated (no security result exists).
2. ``NO-GO``: an open, established finding of a blocking severity without a valid risk acceptance, or a
   failed mandatory control without one. Incomplete coverage never masks this.
3. ``INSUFFICIENT EVIDENCE``: the assessment did not complete, the target identity is unbound, a mandatory
   control was not tested, nothing was verified, or an unverified finding of a severity that needs
   verification (default critical) is open.
4. ``CONDITIONAL GO``: accepted risks, unverified findings of conditional severities (default high), findings
   awaiting validation, completion with limitations, incomplete coverage, unverified fixes, or operator
   dismissals of established findings.
5. ``GO``: none of the above.

A risk acceptance never turns a failed control into PASS and never removes a finding: an accepted blocking
item still prevents an unqualified GO.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITY_ORDER: dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


class ConfirmationClass(StrEnum):
    RUNTIME_CONFIRMED = "runtime_confirmed"
    SOURCE_CONFIRMED = "source_confirmed"
    SOURCE_SUPPORTED = "source_supported"
    MODEL_CORROBORATED = "model_corroborated"
    SUSPECTED = "suspected"
    REFUTED = "refuted"


#: Report order (strongest evidence first).
CLASS_ORDER = [c.value for c in ConfirmationClass]


class Disposition(StrEnum):
    """Operator disposition of a finding (history kept in the governance audit chain)."""

    OPEN = "open"
    FALSE_POSITIVE = "false_positive"
    RISK_ACCEPTED = "risk_accepted"  # derived from a valid acceptance; never set directly
    FIX_CLAIMED = "fix_claimed"  # a correction exists (in a later version) but is not verified
    REOPENED = "reopened"


#: Remediation states live on remediation records, not on a finding: a verified fix applies to the *later*
#: target version that was re-assessed, never to the version this assessment covers.
REMEDIATION_STATES = ("fix_claimed", "fixed_verified", "verification_failed")


class Decision(StrEnum):
    NOT_ASSESSED = "NOT_ASSESSED"
    NO_GO = "NO-GO"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT EVIDENCE"
    CONDITIONAL_GO = "CONDITIONAL GO"
    GO = "GO"


PRECEDENCE: dict[Decision, int] = {
    Decision.NOT_ASSESSED: 0,
    Decision.NO_GO: 1,
    Decision.INSUFFICIENT_EVIDENCE: 2,
    Decision.CONDITIONAL_GO: 3,
    Decision.GO: 4,
}


def classify_static(kind: str) -> ConfirmationClass:
    return ConfirmationClass.SOURCE_CONFIRMED if kind == "source_confirmed" else ConfirmationClass.SUSPECTED


def classify_ai(status: str) -> ConfirmationClass:
    return {
        "source_supported": ConfirmationClass.SOURCE_SUPPORTED,
        "model_corroborated": ConfirmationClass.MODEL_CORROBORATED,
        "ai_suspected": ConfirmationClass.SUSPECTED,
    }.get(status, ConfirmationClass.REFUTED)  # challenge_rejected, rejected_invalid_evidence


def classify_runtime(status: str) -> ConfirmationClass:
    if status == "runtime_confirmed":
        return ConfirmationClass.RUNTIME_CONFIRMED
    if status == "refuted":
        return ConfirmationClass.REFUTED
    return ConfirmationClass.SUSPECTED  # observed, suspected, inconclusive


class FindingCategory(StrEnum):
    """What a finding *is*, orthogonal to its evidence class (owner decision 2026-12-04).

    A source-confirmed SAFE check states a configuration fact about a control (for example "shell strict mode
    incomplete" or "image runs as root"). It is a confirmed **control observation**, never a confirmed
    **vulnerability**: only runtime confirmation under the M5 evidence rules establishes a vulnerability. The
    evidence class and the release-gate rules are unchanged; categories keep counts, metrics and conclusions from
    presenting control observations or informational findings as vulnerabilities.
    """

    CONFIRMED_VULNERABILITY = "confirmed_vulnerability"
    CONFIRMED_CONTROL_OBSERVATION = "confirmed_control_observation"
    SUSPECTED_VULNERABILITY = "suspected_vulnerability"
    INFORMATIONAL = "informational"
    REFUTED = "refuted"


CATEGORY_ORDER = [c.value for c in FindingCategory]


def categorize(confirmation_class: str, severity: str) -> FindingCategory:
    if confirmation_class == ConfirmationClass.REFUTED:
        return FindingCategory.REFUTED
    if confirmation_class == ConfirmationClass.RUNTIME_CONFIRMED:
        return FindingCategory.CONFIRMED_VULNERABILITY
    if confirmation_class == ConfirmationClass.SOURCE_CONFIRMED:
        return FindingCategory.CONFIRMED_CONTROL_OBSERVATION
    if severity == "info":
        return FindingCategory.INFORMATIONAL
    return FindingCategory.SUSPECTED_VULNERABILITY


AWAITING_VALIDATION_STATES = frozenset({"NOT_REQUESTED", "AWAITING_APPROVAL", "APPROVED", "VALIDATING", "INCONCLUSIVE"})


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ReleasePolicy(_Strict):
    """A versioned, deterministic release policy. Owners may supply their own (YAML); models never can."""

    policy_id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{1,63}$")
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    description: str = Field(min_length=1, max_length=2000)
    blocking_severities: tuple[Severity, ...] = ("critical", "high")
    established_classes: tuple[ConfirmationClass, ...] = (
        ConfirmationClass.RUNTIME_CONFIRMED,
        ConfirmationClass.SOURCE_CONFIRMED,
    )
    #: Unverified open findings of these severities make the evidence insufficient for a decision.
    unverified_insufficient_severities: tuple[Severity, ...] = ("critical",)
    #: Unverified open findings of these severities withhold an unqualified GO.
    unverified_conditional_severities: tuple[Severity, ...] = ("high", "medium")
    #: Requirement or check references that must be verified PASS (e.g. "asvs:V6.2.1", "check:SAFE-SEC-001").
    mandatory_controls: tuple[str, ...] = ()
    #: Fewer verified (PASS) requirements than this → INSUFFICIENT EVIDENCE.
    minimum_verified_requirements: int = Field(default=1, ge=0)
    #: Verified fraction of applicable requirements needed for an unqualified GO (1.0 = complete coverage).
    go_requires_verified_fraction: float = Field(default=1.0, ge=0.0, le=1.0)
    #: Highest severity an owner may accept. Above it, acceptance is refused and the item stays blocking.
    risk_acceptance_max_severity: Severity = "high"
    #: Longest acceptance term in days.
    risk_acceptance_max_days: int = Field(default=180, ge=1, le=730)
    allowed_assessment_states: tuple[str, ...] = ("COMPLETED", "COMPLETED_WITH_LIMITATIONS")

    @model_validator(mode="after")
    def _sane(self) -> ReleasePolicy:
        if ConfirmationClass.MODEL_CORROBORATED in self.established_classes:
            raise ValueError("model agreement is not evidence: model_corroborated cannot be an established class")
        if (
            ConfirmationClass.SUSPECTED in self.established_classes
            or ConfirmationClass.REFUTED in self.established_classes
        ):
            raise ValueError("suspected and refuted findings cannot be established")
        if not self.blocking_severities:
            raise ValueError("at least one blocking severity is required")
        return self

    def canonical_json(self) -> str:
        return json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))

    def sha256(self) -> str:
        return hashlib.sha256(self.canonical_json().encode()).hexdigest()


DEFAULT_POLICY = ReleasePolicy(
    policy_id="safe-default",
    version="1.0.0",
    description=(
        "SAFE default release policy: established critical/high findings block release; unverified critical "
        "findings make the evidence insufficient; unverified high/medium findings, accepted risks, findings "
        "awaiting validation, limitations and incomplete coverage withhold an unqualified GO."
    ),
)


class GateFinding(_Strict):
    ref: str
    severity: Severity
    confirmation_class: ConfirmationClass
    disposition: Disposition = Disposition.OPEN
    awaiting_validation: bool = False
    title: str = ""


class GateControl(_Strict):
    ref: str
    state: Literal["PASS", "FAIL", "PARTIALLY VERIFIED", "NOT TESTED", "NOT APPLICABLE"]
    severity: Severity = "high"


class GateAcceptance(_Strict):
    acceptance_id: str
    refs: tuple[str, ...]
    target_id: str
    target_identity_sha256: str
    expires_at: str
    state: Literal["active", "revoked"]


class GateInputs(_Strict):
    assessment_id: str
    simulated: bool
    assessment_state: str
    target_id: str
    target_identity_sha256: str | None
    findings: tuple[GateFinding, ...] = ()
    controls: tuple[GateControl, ...] = ()
    applicable_requirements: int = Field(default=0, ge=0)
    verified_requirements: int = Field(default=0, ge=0)
    acceptances: tuple[GateAcceptance, ...] = ()

    def sha256(self) -> str:
        """Order-independent digest of the inputs (lists are sorted by reference before hashing)."""
        d = self.model_dump(mode="json")
        d["findings"] = sorted(d["findings"], key=lambda x: (x["ref"], x["disposition"]))
        d["controls"] = sorted(d["controls"], key=lambda x: x["ref"])
        d["acceptances"] = sorted(d["acceptances"], key=lambda x: x["acceptance_id"])
        return hashlib.sha256(json.dumps(d, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Reason(_Strict):
    level: Decision
    code: str
    message: str
    refs: tuple[str, ...] = ()


class GateResult(_Strict):
    decision: Decision
    policy_id: str
    policy_version: str
    policy_sha256: str
    inputs_sha256: str
    evaluated_at: str
    reasons: tuple[Reason, ...]
    accepted_refs: tuple[str, ...] = ()
    expired_or_invalid_acceptances: tuple[str, ...] = ()
    statement: str


STATEMENT = (
    "This decision applies SAFE's evidence to a release policy. It covers only what was tested; a completed "
    "assessment does not establish comprehensive security assurance."
)


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def valid_acceptances(inputs: GateInputs, policy: ReleasePolicy, now: str) -> tuple[dict[str, str], list[str]]:
    """Map ref → acceptance id for acceptances that qualify now; list the ones that do not."""
    accepted: dict[str, str] = {}
    invalid: list[str] = []
    t = _parse(now)
    for a in sorted(inputs.acceptances, key=lambda x: x.acceptance_id):
        ok = (
            a.state == "active"
            and _parse(a.expires_at) > t
            and a.target_id == inputs.target_id
            and inputs.target_identity_sha256 is not None
            and a.target_identity_sha256 == inputs.target_identity_sha256
        )
        if not ok:
            invalid.append(a.acceptance_id)
            continue
        for r in a.refs:
            accepted.setdefault(r, a.acceptance_id)
    return accepted, invalid


def evaluate(inputs: GateInputs, policy: ReleasePolicy, now: str) -> GateResult:
    """Deterministic release decision. Same inputs, policy and ``now`` → same result (and same hashes)."""
    reasons: list[Reason] = []

    def add(level: Decision, code: str, message: str, refs: list[str] | tuple[str, ...] = ()) -> None:
        reasons.append(Reason(level=level, code=code, message=message, refs=tuple(sorted(refs))))

    accepted, invalid = valid_acceptances(inputs, policy, now)
    max_accept = SEVERITY_ORDER[policy.risk_acceptance_max_severity]
    used_acceptances: set[str] = set()

    if inputs.simulated:
        add(Decision.NOT_ASSESSED, "simulated", "simulated assessment: no security result exists")
    else:
        if invalid:
            add(
                Decision.CONDITIONAL_GO,
                "acceptance_not_applied",
                "risk acceptances that are expired, revoked or bound to another target version were not applied",
                invalid,
            )
        # ---- findings
        blocking: list[str] = []
        accepted_blocking: list[str] = []
        refused_acceptance: list[str] = []
        insufficient: list[str] = []
        conditional: list[str] = []
        awaiting: list[str] = []
        fix_unverified: list[str] = []
        dismissed_established: list[str] = []
        for f in sorted(inputs.findings, key=lambda x: x.ref):
            if f.confirmation_class == ConfirmationClass.REFUTED:
                continue
            established = f.confirmation_class in policy.established_classes
            if f.disposition == Disposition.FALSE_POSITIVE:
                if established:
                    dismissed_established.append(f.ref)
                continue
            if f.awaiting_validation and f.severity != "info":
                awaiting.append(f.ref)
            if established and f.severity in policy.blocking_severities:
                if f.disposition == Disposition.FIX_CLAIMED:
                    fix_unverified.append(f.ref)
                acc = accepted.get(f.ref)
                if acc is not None and SEVERITY_ORDER[f.severity] <= max_accept:
                    accepted_blocking.append(f.ref)
                    used_acceptances.add(acc)
                else:
                    if acc is not None:
                        refused_acceptance.append(f.ref)
                    blocking.append(f.ref)
            elif not established:
                if f.severity in policy.unverified_insufficient_severities:
                    insufficient.append(f.ref)
                elif f.severity in policy.unverified_conditional_severities:
                    conditional.append(f.ref)
        if blocking:
            add(
                Decision.NO_GO,
                "established_blocking_findings",
                f"{len(blocking)} open established finding(s) of a blocking severity without a valid risk acceptance",
                blocking,
            )
        if refused_acceptance:
            add(
                Decision.NO_GO,
                "acceptance_above_policy_limit",
                f"risk acceptance is not permitted above severity {policy.risk_acceptance_max_severity}",
                refused_acceptance,
            )
        if insufficient:
            add(
                Decision.INSUFFICIENT_EVIDENCE,
                "unverified_critical_findings",
                "unverified findings of a severity that requires verification before a release decision",
                insufficient,
            )
        if accepted_blocking:
            add(
                Decision.CONDITIONAL_GO,
                "accepted_risks",
                "blocking findings are covered by valid risk acceptances (the findings remain open)",
                accepted_blocking,
            )
        if conditional:
            add(Decision.CONDITIONAL_GO, "unverified_findings", "unverified findings remain open", conditional)
        if awaiting:
            add(Decision.CONDITIONAL_GO, "awaiting_validation", "findings are awaiting validation", awaiting)
        if fix_unverified:
            add(Decision.CONDITIONAL_GO, "fix_unverified", "fixes are claimed but not verified", fix_unverified)
        if dismissed_established:
            add(
                Decision.CONDITIONAL_GO,
                "established_findings_dismissed",
                "the operator dismissed established findings as false positives",
                dismissed_established,
            )
        # ---- controls
        controls = {c.ref: c for c in inputs.controls}
        failed, failed_accepted, untested = [], [], []
        for ref in sorted(policy.mandatory_controls):
            c = controls.get(ref)
            if c is None or c.state in ("NOT TESTED", "PARTIALLY VERIFIED"):
                untested.append(ref)
            elif c.state == "FAIL":
                acc = accepted.get(ref)
                if acc is not None and SEVERITY_ORDER[c.severity] <= max_accept:
                    failed_accepted.append(ref)
                    used_acceptances.add(acc)
                else:
                    failed.append(ref)
        if failed:
            add(Decision.NO_GO, "mandatory_controls_failed", "mandatory controls failed", failed)
        if untested:
            add(
                Decision.INSUFFICIENT_EVIDENCE,
                "mandatory_controls_not_verified",
                "mandatory controls were not (fully) verified",
                untested,
            )
        if failed_accepted:
            add(
                Decision.CONDITIONAL_GO,
                "failed_controls_accepted",
                "failed mandatory controls are covered by risk acceptances (they remain FAIL)",
                failed_accepted,
            )
        # ---- assessment completeness and coverage
        if inputs.assessment_state not in policy.allowed_assessment_states:
            add(
                Decision.INSUFFICIENT_EVIDENCE,
                "assessment_incomplete",
                f"assessment state {inputs.assessment_state} is not a completed state",
            )
        elif inputs.assessment_state == "COMPLETED_WITH_LIMITATIONS":
            add(Decision.CONDITIONAL_GO, "completed_with_limitations", "the assessment completed with limitations")
        if not inputs.target_identity_sha256:
            add(Decision.INSUFFICIENT_EVIDENCE, "target_identity_unbound", "the target identity is not bound")
        if inputs.verified_requirements < policy.minimum_verified_requirements:
            add(
                Decision.INSUFFICIENT_EVIDENCE,
                "too_little_verification",
                f"{inputs.verified_requirements} requirement(s) verified; the policy needs at least "
                f"{policy.minimum_verified_requirements}",
            )
        denominator = inputs.applicable_requirements
        fraction = inputs.verified_requirements / denominator if denominator else 0.0
        if fraction < policy.go_requires_verified_fraction:
            add(
                Decision.CONDITIONAL_GO,
                "incomplete_coverage",
                f"{inputs.verified_requirements} of {denominator} applicable requirements verified "
                f"({fraction:.1%}); an unqualified GO needs {policy.go_requires_verified_fraction:.0%}",
            )
    decision = min((r.level for r in reasons), key=lambda d: PRECEDENCE[d], default=Decision.GO)
    return GateResult(
        decision=decision,
        policy_id=policy.policy_id,
        policy_version=policy.version,
        policy_sha256=policy.sha256(),
        inputs_sha256=inputs.sha256(),
        evaluated_at=now,
        reasons=tuple(sorted(reasons, key=lambda r: (PRECEDENCE[r.level], r.code))),
        accepted_refs=tuple(sorted(r for r, a in accepted.items() if a in used_acceptances)),
        expired_or_invalid_acceptances=tuple(invalid),
        statement=STATEMENT,
    )


def load_policy(data: dict[str, Any]) -> ReleasePolicy:
    """Validate an owner-supplied policy document (YAML/JSON already parsed)."""
    return ReleasePolicy.model_validate(data)
