"""AC-M8 (§12): CONDITIONAL GO can never conceal insufficient mandatory verification; NO-GO keeps precedence;
risk acceptances never turn FAIL into PASS and only apply when active, unexpired and bound to the target version.

Exhaustive generated combinations are checked against an oracle written from the policy text (ADR / docs), not
from the implementation's branch structure.
"""

from __future__ import annotations

import itertools

from safe_framework.governance.model import (
    DEFAULT_POLICY,
    Decision,
    GateAcceptance,
    GateControl,
    GateInputs,
    evaluate,
)

NOW = "2026-12-03T12:00:00Z"
IDENT = "a" * 64
MANDATORY = ("ctl:A", "ctl:B")
POLICY = DEFAULT_POLICY.model_copy(update={"mandatory_controls": MANDATORY})
STATES = ("PASS", "FAIL", "PARTIALLY VERIFIED", "NOT TESTED", None)  # None: control missing from the results
ACCEPTANCES = {
    "none": None,
    "valid": {"state": "active", "expires_at": "2027-01-01T00:00:00Z", "target_identity_sha256": IDENT},
    "expired": {"state": "active", "expires_at": NOW, "target_identity_sha256": IDENT},
    "revoked": {"state": "revoked", "expires_at": "2027-01-01T00:00:00Z", "target_identity_sha256": IDENT},
    "other_version": {"state": "active", "expires_at": "2027-01-01T00:00:00Z", "target_identity_sha256": "b" * 64},
}


def _inputs(states: tuple[str | None, ...], acc: str, sev: str, asm_state: str, bound: bool) -> GateInputs:
    controls = tuple(
        GateControl(ref=ref, state=st, severity=sev)  # type: ignore[arg-type]
        for ref, st in zip(MANDATORY, states, strict=True)
        if st is not None
    )
    a = ACCEPTANCES[acc]
    acceptances = (
        () if a is None else (GateAcceptance(acceptance_id="rsk_1", refs=MANDATORY, target_id="tgt_1", **a),)  # type: ignore[arg-type]
    )
    return GateInputs(
        assessment_id="asm_prop",
        simulated=False,
        assessment_state=asm_state,
        target_id="tgt_1",
        target_identity_sha256=IDENT if bound else None,
        controls=controls,
        applicable_requirements=10,
        verified_requirements=10,
        acceptances=acceptances,
    )


def test_generated_gate_precedence_and_acceptance_properties() -> None:
    checked = 0
    seen: set[Decision] = set()
    for states, acc, sev, asm_state, bound in itertools.product(
        itertools.product(STATES, repeat=2),
        ACCEPTANCES,
        ("high", "critical"),
        ("COMPLETED", "COMPLETED_WITH_LIMITATIONS", "FAILED", "INTERRUPTED"),
        (True, False),
    ):
        i = _inputs(states, acc, sev, asm_state, bound)
        r = evaluate(i, POLICY, NOW)
        seen.add(r.decision)
        applies = acc == "valid" and bound and sev != "critical"  # max acceptable severity: high
        failed_unaccepted = any(s == "FAIL" for s in states) and not applies
        gap = (
            any(s in ("PARTIALLY VERIFIED", "NOT TESTED", None) for s in states)
            or asm_state not in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS")
            or not bound
        )
        label = (states, acc, sev, asm_state, bound, r.decision, [x.code for x in r.reasons])
        if failed_unaccepted:
            assert r.decision == Decision.NO_GO, label  # NO-GO precedence, whatever else is missing
        elif gap:
            assert r.decision == Decision.INSUFFICIENT_EVIDENCE, label  # never CONDITIONAL GO or GO
        elif (
            any(s == "FAIL" for s in states)  # accepted failures stay visible as a condition
            or asm_state == "COMPLETED_WITH_LIMITATIONS"
            or acc in ("expired", "revoked", "other_version")  # listed as not applied; a valid unused one is moot
        ):
            assert r.decision == Decision.CONDITIONAL_GO, label
        else:
            assert r.decision == Decision.GO, label
        # an acceptance never changes a control result and is listed when used
        assert tuple(c.state for c in i.controls) == tuple(s for s in states if s is not None)
        if r.decision == Decision.CONDITIONAL_GO and any(s == "FAIL" for s in states):
            assert "failed_controls_accepted" in {x.code for x in r.reasons}, label
        # an acceptance never covers an untested mandatory control
        if any(s in ("PARTIALLY VERIFIED", "NOT TESTED", None) for s in states):
            assert r.decision not in (Decision.GO, Decision.CONDITIONAL_GO), label
        checked += 1
    assert checked == 25 * 5 * 2 * 4 * 2
    assert {Decision.GO, Decision.CONDITIONAL_GO, Decision.INSUFFICIENT_EVIDENCE, Decision.NO_GO} <= seen
