"""M2 pure decision logic: ceilings, effective plan, isolation, destinations, approvals, applicability.

These functions are what M5 enforcement will call; in M2 they are tested in isolation with
synthetic data. Nothing here performs network access or executes an approval.
"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from safe_framework.schemas.approvals import (
    ApprovalDecision,
    ApprovalRequest,
    ExecutionRefusal,
    ExecutionUse,
    ValidationState,
    evaluate_execution_start,
    may_continue_execution,
    validation_transition_allowed,
)
from safe_framework.schemas.common import EnvironmentClass, IsolationLevel, OperationRiskClass, PolicyLevel, TargetKind
from safe_framework.schemas.network import DestinationDecision, DestinationPolicy, check_destination, check_redirect
from safe_framework.schemas.policy import (
    CAPABILITIES,
    PRODUCTION_MAX_POLICY,
    Capability,
    ExclusionReason,
    PlanTarget,
    compute_effective_plan,
    environment_ceiling,
    isolation_sufficient,
)
from safe_framework.schemas.targets import ProductionApplicability, ReplicaProductionComparison
from tests import schema_fixtures as fx

P = PolicyLevel
E = EnvironmentClass

# ------------------------------------------------------------------------------- ceilings


def test_production_ceiling_is_a_code_constant_p2() -> None:
    assert PRODUCTION_MAX_POLICY is P.P2
    assert environment_ceiling(E.PRODUCTION, disposable=True, digest_pinned=True, synthetic_data=True) is P.P2


@pytest.mark.parametrize(
    ("env", "kw", "ceiling"),
    [
        (E.STAGING, {}, P.P4),
        (E.ISOLATED_REPLICA, {"disposable": True, "digest_pinned": True, "synthetic_data": True}, P.P5),
        (E.ISOLATED_REPLICA, {"disposable": True, "digest_pinned": True}, P.P4),
        (E.MACOS_NATIVE, {"isolation": IsolationLevel.I0}, P.P2),
        (E.MACOS_NATIVE, {"isolation": IsolationLevel.I1}, P.P2),
        (E.MACOS_NATIVE, {"isolation": IsolationLevel.I2}, P.P3),
        (E.MACOS_NATIVE, {"isolation": IsolationLevel.I3, "disposable": True, "digest_pinned": True}, P.P5),
        (E.MACOS_NATIVE, {"isolation": IsolationLevel.I3}, P.P4),
    ],
)
def test_environment_ceilings(env: EnvironmentClass, kw: dict[str, object], ceiling: PolicyLevel) -> None:
    assert environment_ceiling(env, **kw) is ceiling  # type: ignore[arg-type]


def test_macos_requires_isolation_level() -> None:
    with pytest.raises(ValueError, match="isolation level"):
        environment_ceiling(E.MACOS_NATIVE)


# ---------------------------------------------------------------- risk-proportional isolation


def test_inspection_never_needs_a_vm() -> None:
    for level in (None, *IsolationLevel):
        assert isolation_sufficient(OperationRiskClass.R0_INSPECT, level)


def test_native_exploit_validation_needs_i3_only() -> None:
    assert not isolation_sufficient(OperationRiskClass.R3_VALIDATE, IsolationLevel.I2)
    assert isolation_sufficient(OperationRiskClass.R3_VALIDATE, IsolationLevel.I3)
    assert not isolation_sufficient(OperationRiskClass.R2_PROBE, IsolationLevel.I1)
    assert isolation_sufficient(OperationRiskClass.R1_OBSERVE, IsolationLevel.I1)
    assert not isolation_sufficient(OperationRiskClass.R1_OBSERVE, IsolationLevel.I0)


def test_static_capabilities_are_inspection() -> None:
    for cap in (Capability.SAST, Capability.SCA, Capability.SECRETS, Capability.IAC_CONFIG):
        assert CAPABILITIES[cap].risk_class is OperationRiskClass.R0_INSPECT
        assert CAPABILITIES[cap].minimum_policy is None


# ------------------------------------------------------------------------- effective plan


def _reasons(cap: Capability, target: PlanTarget, policy: PolicyLevel) -> set[ExclusionReason]:
    (entry,) = compute_effective_plan({cap}, [target], policy)
    return set(entry.reasons)


def test_only_m3_static_capabilities_run_and_the_rest_say_why() -> None:
    plan = compute_effective_plan(
        set(Capability),
        [PlanTarget(target_identity_id="tid_src001", kind=TargetKind.SOURCE_REPOSITORY)],
        P.P1,
    )
    running = {e.capability for e in plan if e.runs_in_this_build}
    assert running == {Capability.SAST, Capability.SCA, Capability.SECRETS, Capability.IAC_CONFIG}
    assert all(e.coverage_state == "NOT_TESTED" and e.reasons for e in plan if e.capability not in running)
    ai = next(e for e in plan if e.capability is Capability.AI_WHITEBOX_REVIEW)
    assert ai.reasons == (ExclusionReason.NOT_IMPLEMENTED_IN_THIS_BUILD,)


def test_production_restrictions_in_plan() -> None:
    prod = PlanTarget(
        target_identity_id="tid_prod001", kind=TargetKind.PRODUCTION_ENVIRONMENT, environment_class=E.PRODUCTION
    )
    assert ExclusionReason.PRODUCTION_V1_RESTRICTION in _reasons(Capability.DAST_ACTIVE, prod, P.P5)
    assert ExclusionReason.PRODUCTION_V1_RESTRICTION in _reasons(Capability.EXPLOIT_VALIDATION, prod, P.P5)
    assert ExclusionReason.NOT_APPLICABLE_TO_TARGET_KIND in _reasons(Capability.SAST, prod, P.P5)
    (passive,) = compute_effective_plan({Capability.DAST_PASSIVE}, [prod], P.P5)
    assert passive.permitted and passive.effective_policy is P.P2  # capped by the code constant


def test_depth_and_policy_never_widen_the_manifest() -> None:
    rep = PlanTarget(
        target_identity_id="tid_rep001",
        kind=TargetKind.ISOLATED_REPLICA,
        environment_class=E.ISOLATED_REPLICA,
        manifest_ceiling=P.P3,
    )
    assert ExclusionReason.MANIFEST_CEILING in _reasons(Capability.EXPLOIT_VALIDATION, rep, P.P5)
    unauth = rep.model_copy(update={"authorized": False})
    assert ExclusionReason.NOT_AUTHORIZED in _reasons(Capability.DAST_ACTIVE, unauth, P.P5)
    assert ExclusionReason.POLICY_BELOW_MINIMUM in _reasons(Capability.FUZZING, rep, P.P2)


def test_macos_plan_isolation() -> None:
    mac = PlanTarget(
        target_identity_id="tid_mac001",
        kind=TargetKind.MACOS_APP_ISOLATED,
        environment_class=E.MACOS_NATIVE,
        isolation_level=IsolationLevel.I1,
    )
    assert {ExclusionReason.ISOLATION_INSUFFICIENT, ExclusionReason.ENVIRONMENT_CEILING} & _reasons(
        Capability.EXPLOIT_VALIDATION, mac, P.P5
    )
    vm = mac.model_copy(update={"isolation_level": IsolationLevel.I3, "environment_ceiling": P.P5})
    (entry,) = compute_effective_plan({Capability.EXPLOIT_VALIDATION}, [vm], P.P4)
    assert entry.permitted and entry.effective_policy is P.P4


# --------------------------------------------------------------------------- destinations


POLICY = DestinationPolicy.model_validate(fx.destination_policy())


def test_destination_allowed() -> None:
    assert check_destination(POLICY, "http://127.0.0.1:8080/search", "GET", ("127.0.0.1",)).allowed


@pytest.mark.parametrize(
    ("url", "method", "resolved", "decision"),
    [
        ("http://127.0.0.1:8081/", "GET", ("127.0.0.1",), DestinationDecision.OUT_OF_SCOPE),  # other port
        ("https://127.0.0.1:8080/", "GET", ("127.0.0.1",), DestinationDecision.OUT_OF_SCOPE),  # other scheme
        ("http://other.example.test:8080/", "GET", ("127.0.0.1",), DestinationDecision.OUT_OF_SCOPE),
        ("https://app.example.com/", "POST", ("203.0.113.5",), DestinationDecision.METHOD_NOT_ALLOWED),
        ("https://app.example.com/", "GET", ("127.0.0.1",), DestinationDecision.FORBIDDEN_ADDRESS_CLASS),
        ("https://app.example.com/", "GET", ("169.254.169.254",), DestinationDecision.FORBIDDEN_ADDRESS_CLASS),
        ("https://app.example.com/", "GET", ("198.51.100.7",), DestinationDecision.ADDRESS_NOT_ALLOWED),
        ("https://app.example.com/", "GET", (), DestinationDecision.NO_RESOLUTION),
        ("https://u:p@app.example.com/", "GET", ("203.0.113.5",), DestinationDecision.INVALID_URL),
        ("ftp://app.example.com/", "GET", ("203.0.113.5",), DestinationDecision.INVALID_URL),
    ],
)
def test_destination_refusals(url: str, method: str, resolved: tuple[str, ...], decision: DestinationDecision) -> None:
    assert check_destination(POLICY, url, method, resolved).decision is decision


def test_dns_rebinding_and_resolution_change() -> None:
    pinned = ("203.0.113.5",)
    changed = check_destination(POLICY, "https://app.example.com/", "GET", ("203.0.113.9",), pinned=pinned)
    assert changed.allowed and "re-validated" in changed.detail  # still inside the allowed range
    moved = check_destination(POLICY, "https://app.example.com/", "GET", ("198.51.100.1",), pinned=pinned)
    assert moved.decision is DestinationDecision.RESOLUTION_CHANGED
    rebind = check_destination(POLICY, "https://app.example.com/", "GET", ("127.0.0.1",), pinned=pinned)
    assert rebind.decision is DestinationDecision.FORBIDDEN_ADDRESS_CLASS


def test_redirects_are_new_destinations() -> None:
    out = check_redirect(
        POLICY, "https://app.example.com/a", "http://169.254.169.254/latest", "GET", ("169.254.169.254",)
    )
    assert out.decision is DestinationDecision.OUT_OF_SCOPE
    rel = check_redirect(POLICY, "https://app.example.com/a", "/b", "GET", ("203.0.113.5",))
    assert rel.allowed


# ------------------------------------------------------------------------------ approvals

REQ = ApprovalRequest.model_validate(fx.approval_request())
NOW = datetime.fromisoformat(fx.T1) + timedelta(minutes=1)


def _dec(kind: str = "approve", **kw: object) -> ApprovalDecision:
    return ApprovalDecision.model_validate(fx.approval_decision(kind, **kw))


def _start(decisions: list[ApprovalDecision], uses: list[ExecutionUse] | None = None, **kw: object) -> object:
    args: dict[str, object] = {
        "now": NOW,
        "recomputed_binding_sha256": REQ.binding_sha256,
        "assessment_id": REQ.assessment_id,
        "run_epoch": REQ.run_epoch,
        "nonce": REQ.nonce,
    }
    args.update(kw)
    return evaluate_execution_start(REQ, decisions, uses or [], **args)  # type: ignore[arg-type]


def test_approved_request_may_start_once() -> None:
    ok = _start([_dec()])
    assert ok.allowed  # type: ignore[attr-defined]
    use = ExecutionUse.model_validate(fx.execution_use())
    replay = _start([_dec()], [use])
    assert not replay.allowed and replay.refusal is ExecutionRefusal.REPLAY  # type: ignore[attr-defined]
    assert replay.security_event == "approval_replay_refused"  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("decisions", "kw", "refusal"),
    [
        ([], {}, ExecutionRefusal.NOT_APPROVED),
        (["deny"], {}, ExecutionRefusal.NOT_APPROVED),
        (["report_only"], {}, ExecutionRefusal.NOT_APPROVED),
        (["approve", "revoke"], {}, ExecutionRefusal.REVOKED),
        (["approve"], {"now": datetime.fromisoformat(fx.T2)}, ExecutionRefusal.EXPIRED),
        (["approve"], {"recomputed_binding_sha256": fx.h("changed")}, ExecutionRefusal.BINDING_CHANGED),
        (["approve"], {"nonce": "e" * 32}, ExecutionRefusal.NONCE_MISMATCH),
        (["approve"], {"assessment_id": "asm_other0001"}, ExecutionRefusal.OTHER_ASSESSMENT),
        (["approve"], {"run_epoch": 2}, ExecutionRefusal.RUN_EPOCH_CHANGED),
    ],
)
def test_execution_refusals(decisions: list[str], kw: dict[str, object], refusal: ExecutionRefusal) -> None:
    decs = []
    for i, k in enumerate(decisions):
        decs.append(_dec(k, decided_at=f"2026-12-02T10:0{5 + i}:00+00:00"))
    res = _start(decs, **kw)
    assert not res.allowed and res.refusal is refusal  # type: ignore[attr-defined]


def test_decision_bound_to_other_binding_is_void() -> None:
    res = _start([_dec(binding_sha256=fx.h("other"))])
    assert res.refusal is ExecutionRefusal.DECISION_BINDING_MISMATCH  # type: ignore[attr-defined]


def test_revocation_stops_running_execution() -> None:
    assert may_continue_execution(REQ, [_dec()], now=NOW)
    assert not may_continue_execution(REQ, [_dec(), _dec("revoke")], now=NOW)


def test_validation_state_machine() -> None:
    V = ValidationState
    assert validation_transition_allowed(V.NOT_REQUESTED, V.AWAITING_APPROVAL)
    assert validation_transition_allowed(V.APPROVED, V.REVOKED)
    assert not validation_transition_allowed(V.AWAITING_APPROVAL, V.VALIDATED)  # needs execution
    assert not validation_transition_allowed(V.DENIED, V.AWAITING_APPROVAL)  # denied stays denied
    assert not validation_transition_allowed(V.NOT_REQUESTED, V.VALIDATING)


# ------------------------------------------------------------------- production applicability


def test_applicability_from_comparison() -> None:
    cmp = ReplicaProductionComparison.model_validate(fx.comparison())
    assert cmp.applicability("payment-flow") is ProductionApplicability.UNCERTAIN
    assert cmp.applicability("xss", tested_on_production=True) is ProductionApplicability.APPLIES_AS_TESTED
    # scale is unknown for every class: an unknown dimension keeps the rating at "uncertain"
    assert cmp.applicability("xss") is ProductionApplicability.UNCERTAIN
    assert any("scale_resources" in limitation for limitation in cmp.limitations())


def test_applicability_identical_environment() -> None:
    data = fx.comparison()
    for d in data["dimensions"]:
        d.update(
            {
                "reference_value_sha256": fx.h(d["dimension"]),
                "reference_source": "deployment_manifest",
                "assessed_value_sha256": fx.h(d["dimension"]),
                "status": "equal",
                "impact": "none",
                "affected_finding_classes": [],
                "limitation": "",
            }
        )
    cmp = ReplicaProductionComparison.model_validate(data)
    assert cmp.applicability("xss") is ProductionApplicability.APPLIES_AS_TESTED
    assert cmp.limitations() == ()


def test_invalidating_difference() -> None:
    data = fx.comparison()
    data["dimensions"][5]["impact"] = "invalidates_class"
    cmp = ReplicaProductionComparison.model_validate(data)
    assert cmp.applicability("payment-flow") is ProductionApplicability.NOT_APPLICABLE_TO_PRODUCTION
