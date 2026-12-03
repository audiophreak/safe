"""AC-M7-01/02/09: deterministic release-gate decisions on scripted scenarios (precedence, acceptance, coverage)."""

from __future__ import annotations

import random

import pytest
from pydantic import ValidationError

from safe_framework.governance.model import (
    DEFAULT_POLICY,
    Disposition,
    GateAcceptance,
    GateControl,
    GateFinding,
    GateInputs,
    ReleasePolicy,
    classify_ai,
    classify_runtime,
    classify_static,
    evaluate,
)
from safe_framework.governance.model import (
    ConfirmationClass as C,
)
from safe_framework.governance.model import (
    Decision as D,
)

NOW = "2026-12-03T12:00:00Z"
IDENT = "a" * 64


def inputs(**kw: object) -> GateInputs:
    base: dict[str, object] = {
        "assessment_id": "asm_test01",
        "simulated": False,
        "assessment_state": "COMPLETED",
        "target_id": "tgt_1",
        "target_identity_sha256": IDENT,
        "applicable_requirements": 10,
        "verified_requirements": 10,
    }
    base.update(kw)
    return GateInputs.model_validate(base)


def f(ref: str, sev: str, cls: C, disp: Disposition = Disposition.OPEN, awaiting: bool = False) -> GateFinding:
    return GateFinding(ref=ref, severity=sev, confirmation_class=cls, disposition=disp, awaiting_validation=awaiting)  # type: ignore[arg-type]


def acc(
    refs: tuple[str, ...], *, expires: str = "2027-01-01T00:00:00Z", ident: str = IDENT, state: str = "active"
) -> GateAcceptance:
    return GateAcceptance(
        acceptance_id="rsk_1",
        refs=refs,
        target_id="tgt_1",
        target_identity_sha256=ident,
        expires_at=expires,
        state=state,  # type: ignore[arg-type]
    )


def decide(i: GateInputs, policy: ReleasePolicy = DEFAULT_POLICY) -> D:
    return evaluate(i, policy, NOW).decision


def codes(i: GateInputs, policy: ReleasePolicy = DEFAULT_POLICY) -> set[str]:
    return {r.code for r in evaluate(i, policy, NOW).reasons}


POLICY_CTRL = DEFAULT_POLICY.model_copy(update={"mandatory_controls": ("asvs:V6.2.1",)})

SCENARIOS: list[tuple[str, GateInputs, ReleasePolicy, D]] = [
    (
        "01 simulated assessment",
        inputs(simulated=True, findings=(f("r:1", "critical", C.RUNTIME_CONFIRMED),)),
        DEFAULT_POLICY,
        D.NOT_ASSESSED,
    ),
    ("02 clean, complete, full coverage", inputs(), DEFAULT_POLICY, D.GO),
    ("03 runtime-confirmed high", inputs(findings=(f("r:1", "high", C.RUNTIME_CONFIRMED),)), DEFAULT_POLICY, D.NO_GO),
    (
        "04 established critical on an incomplete assessment",
        inputs(
            assessment_state="FAILED", verified_requirements=0, findings=(f("s:1", "critical", C.SOURCE_CONFIRMED),)
        ),
        DEFAULT_POLICY,
        D.NO_GO,
    ),
    (
        "05 suspected critical",
        inputs(findings=(f("s:2", "critical", C.SUSPECTED),)),
        DEFAULT_POLICY,
        D.INSUFFICIENT_EVIDENCE,
    ),
    ("06 suspected high", inputs(findings=(f("s:3", "high", C.SUSPECTED),)), DEFAULT_POLICY, D.CONDITIONAL_GO),
    (
        "07 model-corroborated critical",
        inputs(findings=(f("a:1", "critical", C.MODEL_CORROBORATED),)),
        DEFAULT_POLICY,
        D.INSUFFICIENT_EVIDENCE,
    ),
    (
        "08 confirmed high with valid acceptance",
        inputs(findings=(f("r:1", "high", C.RUNTIME_CONFIRMED),), acceptances=(acc(("r:1",)),)),
        DEFAULT_POLICY,
        D.CONDITIONAL_GO,
    ),
    (
        "09 confirmed high with expired acceptance",
        inputs(
            findings=(f("r:1", "high", C.RUNTIME_CONFIRMED),),
            acceptances=(acc(("r:1",), expires="2026-12-01T00:00:00Z"),),
        ),
        DEFAULT_POLICY,
        D.NO_GO,
    ),
    (
        "10 acceptance bound to another target version",
        inputs(findings=(f("r:1", "high", C.RUNTIME_CONFIRMED),), acceptances=(acc(("r:1",), ident="b" * 64),)),
        DEFAULT_POLICY,
        D.NO_GO,
    ),
    (
        "11 critical accepted above the policy limit",
        inputs(findings=(f("r:1", "critical", C.RUNTIME_CONFIRMED),), acceptances=(acc(("r:1",)),)),
        DEFAULT_POLICY,
        D.NO_GO,
    ),
    (
        "12 medium awaiting validation",
        inputs(findings=(f("r:2", "medium", C.SUSPECTED, awaiting=True),)),
        DEFAULT_POLICY,
        D.CONDITIONAL_GO,
    ),
    (
        "13 mandatory control failed",
        inputs(controls=(GateControl(ref="asvs:V6.2.1", state="FAIL"),)),
        POLICY_CTRL,
        D.NO_GO,
    ),
    (
        "14 mandatory control failed but accepted",
        inputs(controls=(GateControl(ref="asvs:V6.2.1", state="FAIL"),), acceptances=(acc(("asvs:V6.2.1",)),)),
        POLICY_CTRL,
        D.CONDITIONAL_GO,
    ),
    ("15 mandatory control not tested", inputs(), POLICY_CTRL, D.INSUFFICIENT_EVIDENCE),
    (
        "16 completed with limitations",
        inputs(assessment_state="COMPLETED_WITH_LIMITATIONS"),
        DEFAULT_POLICY,
        D.CONDITIONAL_GO,
    ),
    ("17 nothing verified", inputs(verified_requirements=0), DEFAULT_POLICY, D.INSUFFICIENT_EVIDENCE),
    ("18 incomplete coverage only", inputs(verified_requirements=4), DEFAULT_POLICY, D.CONDITIONAL_GO),
    (
        "19 fix claimed, not verified",
        inputs(findings=(f("r:1", "high", C.RUNTIME_CONFIRMED, Disposition.FIX_CLAIMED),)),
        DEFAULT_POLICY,
        D.NO_GO,
    ),
    (
        "20 fix claimed on a suspected high finding",
        inputs(findings=(f("s:4", "high", C.SUSPECTED, Disposition.FIX_CLAIMED),)),
        DEFAULT_POLICY,
        D.CONDITIONAL_GO,
    ),
    ("21 refuted finding ignored", inputs(findings=(f("r:1", "critical", C.REFUTED),)), DEFAULT_POLICY, D.GO),
    (
        "22 established finding dismissed as false positive",
        inputs(findings=(f("r:1", "high", C.RUNTIME_CONFIRMED, Disposition.FALSE_POSITIVE),)),
        DEFAULT_POLICY,
        D.CONDITIONAL_GO,
    ),
    (
        "23 revoked acceptance not applied",
        inputs(findings=(f("r:1", "high", C.RUNTIME_CONFIRMED),), acceptances=(acc(("r:1",), state="revoked"),)),
        DEFAULT_POLICY,
        D.NO_GO,
    ),
    ("24 unbound target identity", inputs(target_identity_sha256=None), DEFAULT_POLICY, D.INSUFFICIENT_EVIDENCE),
    (
        "25 source-supported critical stays unverified",
        inputs(findings=(f("a:2", "critical", C.SOURCE_SUPPORTED),)),
        DEFAULT_POLICY,
        D.INSUFFICIENT_EVIDENCE,
    ),
    ("26 low suspected finding only", inputs(findings=(f("s:9", "low", C.SUSPECTED),)), DEFAULT_POLICY, D.GO),
]


@pytest.mark.parametrize(("name", "i", "policy", "expected"), SCENARIOS, ids=[s[0] for s in SCENARIOS])
def test_scripted_scenarios(name: str, i: GateInputs, policy: ReleasePolicy, expected: D) -> None:
    assert decide(i, policy) == expected, evaluate(i, policy, NOW).reasons


def test_no_go_is_not_masked_by_incomplete_coverage() -> None:
    r = evaluate(SCENARIOS[3][1], DEFAULT_POLICY, NOW)
    assert r.decision == D.NO_GO
    assert {"established_blocking_findings", "assessment_incomplete", "too_little_verification"} <= {
        x.code for x in r.reasons
    }
    # reasons are ordered by precedence: the NO-GO reason comes first
    assert r.reasons[0].level == D.NO_GO


def test_acceptance_never_changes_the_control_or_finding() -> None:
    i = SCENARIOS[13][1]
    r = evaluate(i, POLICY_CTRL, NOW)
    assert r.accepted_refs == ("asvs:V6.2.1",)
    assert i.controls[0].state == "FAIL"  # still FAIL
    assert "failed_controls_accepted" in {x.code for x in r.reasons}


def test_acceptance_expires_at_the_exact_instant() -> None:
    i = inputs(findings=(f("r:1", "high", C.RUNTIME_CONFIRMED),), acceptances=(acc(("r:1",), expires=NOW),))
    assert decide(i) == D.NO_GO
    assert evaluate(i, DEFAULT_POLICY, NOW).expired_or_invalid_acceptances == ("rsk_1",)


def test_awaiting_validation_never_yields_unqualified_go() -> None:
    for sev in ("critical", "high", "medium", "low"):
        i = inputs(findings=(f("r:x", sev, C.SUSPECTED, awaiting=True),))
        assert decide(i) != D.GO


def test_determinism_and_order_independence() -> None:
    fs = [f(f"s:{n}", random.Random(n).choice(["low", "medium", "high"]), C.SUSPECTED) for n in range(30)]
    a = evaluate(inputs(findings=tuple(fs)), DEFAULT_POLICY, NOW)
    random.Random(7).shuffle(fs)
    b = evaluate(inputs(findings=tuple(fs)), DEFAULT_POLICY, NOW)
    assert a == b and a.inputs_sha256 == b.inputs_sha256


def test_policy_refuses_model_agreement_as_establishment() -> None:
    with pytest.raises(ValidationError):
        DEFAULT_POLICY.model_validate(
            {
                **DEFAULT_POLICY.model_dump(mode="json"),
                "established_classes": ["runtime_confirmed", "model_corroborated"],
            }
        )
    with pytest.raises(ValidationError):
        DEFAULT_POLICY.model_validate({**DEFAULT_POLICY.model_dump(mode="json"), "established_classes": ["suspected"]})
    with pytest.raises(ValidationError):
        DEFAULT_POLICY.model_validate({**DEFAULT_POLICY.model_dump(mode="json"), "unknown": 1})


def test_policy_hash_is_versioned_and_stable() -> None:
    assert DEFAULT_POLICY.sha256() == ReleasePolicy.model_validate(DEFAULT_POLICY.model_dump(mode="json")).sha256()
    changed = DEFAULT_POLICY.model_copy(update={"blocking_severities": ("critical",)})
    assert changed.sha256() != DEFAULT_POLICY.sha256()


def test_status_mapping_never_upgrades_model_output() -> None:
    assert classify_ai("model_corroborated") == C.MODEL_CORROBORATED
    assert classify_ai("ai_suspected") == C.SUSPECTED
    assert classify_ai("source_supported") == C.SOURCE_SUPPORTED
    assert classify_ai("challenge_rejected") == C.REFUTED
    assert classify_ai("verified") == C.REFUTED  # unknown statuses never count
    assert classify_static("source_confirmed") == C.SOURCE_CONFIRMED
    assert classify_static("scanner_observation") == C.SUSPECTED
    assert classify_runtime("runtime_confirmed") == C.RUNTIME_CONFIRMED
    assert classify_runtime("inconclusive") == C.SUSPECTED
