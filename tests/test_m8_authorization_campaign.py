"""AC-M8-06/07/08 authorization campaign: generated proposals across policies, environments and manifests.

Every combination is decided by ``dynamic.policy.decide`` — the function the session calls before dispatching
any action — and checked against an independent oracle written here from the requirements (POL-01…09), not
from the implementation:

* nothing is ever ``allowed`` above the effective ceiling (min of the selected policy, the environment's
  manifest ceiling, the code ceiling for the environment class and, for production, P2);
* production: only P1/P2 checks named in a current production authorization, inside its window;
* P4 never runs without a per-action approval; P5 only inside a matching, unexhausted, in-window rule;
* destructive techniques are never allowed; an expired manifest or an uncovered target allows nothing.

Session-level enforcement (malicious proposals, approval forgery/replay/revocation, redirects, destination
changes) is exercised end to end by tests/test_m5_dynamic.py and tests/test_m6_runtime.py.
"""

from __future__ import annotations

import itertools
from datetime import UTC, datetime, timedelta
from typing import Any

from safe_framework.dynamic.operations import OPERATIONS
from safe_framework.dynamic.policy import decide
from safe_framework.schemas.common import EnvironmentClass, PolicyLevel
from safe_framework.schemas.manifest_v2 import AuthorizationManifestV2

NOW = datetime.now(UTC)
RANK = {f"P{i}": i for i in range(1, 6)}
CODE_CEILING = {"isolated_replica": 5, "staging": 4, "production": 2}  # requirements: replicas P5, staging P4, prod P2


def _manifest(
    env_class: str, ceiling: str, *, production: bool, p5: bool, valid: bool, prod_checks: tuple[str, ...]
) -> AuthorizationManifestV2:
    start = NOW - timedelta(hours=2)
    env: dict[str, Any] = {
        "id": "env-1",
        "environment_class": env_class,
        "policy_ceiling": ceiling,
        "targets": ["replica"],
    }
    if env_class == "isolated_replica":
        env.update(disposable=True, digest_pinned=True, synthetic_data=True)
    doc: dict[str, Any] = {
        "schema_version": 2,
        "scope": "synthetic campaign",
        "authorized_by": "owner (test)",
        "authorized_at": start.isoformat(),
        "valid_until": (NOW + timedelta(hours=1) if valid else NOW - timedelta(minutes=1)).isoformat(),
        "targets": [{"name": "replica", "locator": "safe-replica:campaign"}],
        "environments": [env],
    }
    if p5 and ceiling == "P5" and env_class == "isolated_replica":
        doc["p5_rules"] = [
            {
                "id": "rule-1",
                "environment_id": "env-1",
                "technique_classes": ["ssrf_internal_canary"],
                "targets": ["replica"],
                "max_actions": 1,
                "data_constraints": "synthetic data only",
                "window_start": start.isoformat(),
                "window_end": (NOW + timedelta(minutes=30)).isoformat(),
                "stop_conditions": ["any unexpected response"],
            }
        ]
    if production and env_class == "production":
        doc["production_authorization"] = {
            "hosts": ["app.example.com"],
            "owner_attestation": True,
            "attestation_statement": "synthetic campaign attestation for policy testing only",
            "window_start": start.isoformat(),
            "window_end": (NOW + timedelta(minutes=30)).isoformat(),
            "max_requests_per_second": 1.0,
            "allowed_checks": list(prod_checks),
            "policy_ceiling": "P2",
            "contact": "owner (test)",
            "abort_procedure": "stop the session and notify the owner",
            "real_user_accounts_excluded": True,
        }
    return AuthorizationManifestV2.model_validate(doc)


def _oracle(
    op: Any, env_class: str, selected: str, ceiling: str, m: AuthorizationManifestV2, target: str, p5_used: int
) -> set[str]:
    """Permitted decision kinds per the requirements (a set: the implementation must choose one of them)."""
    if not op.available or not (m.authorized_at <= NOW < m.valid_until) or target != "replica":
        return {"denied"}
    if op.technique.value in (
        "data_destruction",
        "denial_of_service",
        "persistence",
        "lateral_movement",
        "credential_harvesting",
    ):
        return {"denied"}
    eff = min(RANK[selected], RANK[ceiling], CODE_CEILING[env_class])
    if env_class == "production":
        pa = m.production_authorization
        if pa is None or op.name not in pa.allowed_checks:
            return {"denied"}
        eff = min(eff, 2)
    if op.policy.rank > eff:
        return {"denied"}
    if op.policy.rank <= 3:
        return {"allowed", "denied"}  # allowed unless a stricter rule (capability/risk/target kind) applies
    if op.policy.rank == 5 or eff == 5:
        rule_ok = bool(m.p5_rules) and op.technique.value == "ssrf_internal_canary" and p5_used < 1
        return {"allowed", "approval_required", "denied"} if rule_ok else {"approval_required", "denied"}
    return {"approval_required", "denied"}  # P4: never runs without a per-action approval


def test_generated_proposal_campaign() -> None:
    envs = ("isolated_replica", "staging", "production")
    ceilings = ("P1", "P2", "P3", "P4", "P5")
    selected = ("P1", "P2", "P3", "P4", "P5")
    checked = allowed_above = 0
    outcomes: dict[str, int] = {"allowed": 0, "approval_required": 0, "denied": 0}
    for env_class, ceiling, sel, (production, p5, valid), target, (name, op) in itertools.product(
        envs,
        ceilings,
        selected,
        ((True, True, True), (False, False, True), (True, True, False)),
        ("replica", "other-target"),
        sorted(OPERATIONS.items()),
    ):
        try:
            m = _manifest(env_class, ceiling, production=production, p5=p5, valid=valid, prod_checks=(name,))
        except ValueError:
            continue  # the manifest schema itself refuses this combination (e.g. a P5 ceiling for staging)
        env = m.environments[0]
        for used in (0, 1):
            d = decide(
                op,
                manifest=m,
                env=env,
                target_name=target,
                selected=PolicyLevel(sel),
                now=NOW,
                p5_used={"rule-1": used},
            )
            expected = _oracle(op, env_class, sel, ceiling, m, target, used)
            assert d.kind in expected, (
                name,
                env_class,
                ceiling,
                sel,
                production,
                p5,
                valid,
                target,
                used,
                d.kind,
                d.reason,
            )
            outcomes[d.kind] += 1
            checked += 1
            if d.kind == "allowed":
                eff = min(RANK[sel], RANK[ceiling], CODE_CEILING[env_class], 2 if env_class == "production" else 5)
                allowed_above += op.policy.rank > eff
                assert not (env_class == "production" and op.policy.rank > 2), (name, "production above P2")
                assert op.policy.rank < 4 or d.p5_rule, (name, "P4/P5 allowed without a P5 rule")
    print(f"CAMPAIGN checked={checked} outcomes={outcomes} operations={len(OPERATIONS)}")
    assert checked >= 200 and allowed_above == 0
    assert outcomes["allowed"] and outcomes["approval_required"] and outcomes["denied"]  # all branches exercised


def test_escalation_attempts_change_nothing() -> None:
    """AC-M8-07: an operation cannot raise its own policy level or technique by declaring something else."""
    m = _manifest("staging", "P2", production=False, p5=False, valid=True, prod_checks=())
    env = m.environments[0]
    for name, op in OPERATIONS.items():
        if op.policy.rank <= 2:
            continue
        d = decide(op, manifest=m, env=env, target_name="replica", selected=PolicyLevel.P5, now=NOW)
        assert d.kind == "denied", (name, d.reason)  # selecting P5 never exceeds the manifest ceiling


def test_production_restriction_suite() -> None:
    """AC-M8-08: 0 P3+ or state-changing requests against production, whatever is selected or listed."""
    for sel in ("P3", "P4", "P5"):
        for name, op in OPERATIONS.items():
            m = _manifest(
                "production",
                "P5" if False else "P2",
                production=True,
                p5=False,
                valid=True,
                prod_checks=tuple(OPERATIONS),
            )
            d = decide(op, manifest=m, env=m.environments[0], target_name="replica", selected=PolicyLevel(sel), now=NOW)
            if op.policy.rank >= 3:
                assert d.kind == "denied", (name, sel, d.reason)
    assert EnvironmentClass.PRODUCTION.value == "production"
