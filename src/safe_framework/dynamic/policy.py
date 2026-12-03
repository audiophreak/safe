"""Independent execution-policy enforcement for every runtime action (POL-01…09, AC-M5-01/08/09/14).

The policy engine is deterministic and has no channel back to a model. Its inputs are the
operation definition, the current authorization manifest (v2), the environment authorization, the
policy level selected for the session, the code-constant ceilings, the clock and the P5 rule usage
so far. It returns one of three decisions:

* **allowed** — run now;
* **approval_required** — P4 (or P5 outside every pre-authorized rule): an owner decision is needed;
* **denied** — refused, with the reason recorded.

Assessment depth, selected disciplines, aggressiveness and authorization stay independent: depth
never appears here.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from safe_framework.dynamic.operations import OperationDef
from safe_framework.schemas.common import EnvironmentClass, PolicyLevel, TargetKind, policy_min
from safe_framework.schemas.manifest_v2 import (
    DESTRUCTIVE_TECHNIQUES,
    AuthorizationManifestV2,
    EnvironmentAuthorization,
)
from safe_framework.schemas.policy import (
    CAPABILITIES,
    PRODUCTION_MAX_POLICY,
    SERVER_ENVIRONMENTS_FOR_RISK,
    environment_ceiling,
    isolation_sufficient,
)

ENV_TO_KIND = {
    EnvironmentClass.ISOLATED_REPLICA: TargetKind.ISOLATED_REPLICA,
    EnvironmentClass.STAGING: TargetKind.STAGING_ENVIRONMENT,
    EnvironmentClass.PRODUCTION: TargetKind.PRODUCTION_ENVIRONMENT,
    EnvironmentClass.MACOS_NATIVE: TargetKind.MACOS_APP_ISOLATED,
}


@dataclass(frozen=True)
class Decision:
    kind: str  # allowed | approval_required | denied
    reason: str
    ceiling: PolicyLevel | None = None
    p5_rule: str | None = None


def effective_ceiling(
    env: EnvironmentAuthorization, selected: PolicyLevel, manifest: AuthorizationManifestV2
) -> PolicyLevel:
    code = environment_ceiling(
        env.environment_class,
        isolation=env.isolation_level,
        disposable=env.disposable,
        digest_pinned=env.digest_pinned,
        synthetic_data=env.synthetic_data,
    )
    levels = [selected, env.policy_ceiling, code]
    if env.environment_class is EnvironmentClass.PRODUCTION:
        levels.append(PRODUCTION_MAX_POLICY)
        if manifest.production_authorization is not None:
            levels.append(manifest.production_authorization.policy_ceiling)
    return policy_min(*levels)


def decide(
    op: OperationDef,
    *,
    manifest: AuthorizationManifestV2,
    env: EnvironmentAuthorization,
    target_name: str,
    selected: PolicyLevel,
    now: datetime,
    p5_used: dict[str, int] | None = None,
) -> Decision:
    if not op.available:
        return Decision("denied", f"capability unavailable: {op.unavailable_reason}")
    if not (manifest.authorized_at <= now < manifest.valid_until):
        return Decision("denied", "authorization manifest is not currently valid")
    if target_name not in env.targets:
        return Decision("denied", "target is not covered by the environment authorization")
    if op.technique in DESTRUCTIVE_TECHNIQUES:
        return Decision("denied", "destructive technique classes are never offered in v1 (POL-09)")
    spec = CAPABILITIES[op.capability]
    kind = ENV_TO_KIND[env.environment_class]
    if kind not in spec.target_kinds:
        return Decision("denied", f"capability {op.capability.value} does not apply to {kind.value}")
    if env.environment_class is EnvironmentClass.PRODUCTION:
        pa = manifest.production_authorization
        if pa is None:
            return Decision("denied", "no production authorization: no request is sent (POL-05)")
        if not spec.production_allowed:
            return Decision("denied", f"{op.capability.value} is never run against production in v1 (POL-06)")
        if not (pa.window_start <= now < pa.window_end):
            return Decision("denied", "outside the production authorization window")
        if op.name not in pa.allowed_checks:
            return Decision("denied", f"{op.name} is not an allowed production check")
    if env.environment_class is not EnvironmentClass.MACOS_NATIVE and (
        env.environment_class not in SERVER_ENVIRONMENTS_FOR_RISK[op.risk]
    ):
        return Decision("denied", f"risk class {op.risk.value} is not permitted in {env.environment_class.value}")
    if env.environment_class is EnvironmentClass.MACOS_NATIVE and not isolation_sufficient(
        op.risk, env.isolation_level
    ):
        return Decision(
            "denied",
            f"{op.risk.value} needs a stronger macOS isolation level than "
            f"{env.isolation_level.value if env.isolation_level else 'none'} (exploit "
            "validation requires a disposable VM, I3)",
        )
    ceiling = effective_ceiling(env, selected, manifest)
    if op.policy.rank > ceiling.rank:
        return Decision("denied", f"{op.name} needs {op.policy.value}; effective ceiling is {ceiling.value}", ceiling)
    if op.policy.rank <= 3:
        return Decision("allowed", f"within effective ceiling {ceiling.value}", ceiling)
    if ceiling is PolicyLevel.P5:
        used = p5_used or {}
        for rule in manifest.p5_rules:
            if (
                rule.environment_id == env.id
                and op.technique in rule.technique_classes
                and target_name in rule.targets
                and rule.window_start <= now < rule.window_end
                and used.get(rule.id, 0) < rule.max_actions
            ):
                return Decision("allowed", f"P5 rule {rule.id} pre-authorizes {op.technique.value}", ceiling, rule.id)
        return Decision(
            "approval_required",
            "no P5 rule covers this action (or its bound is used up); falls back to a per-action owner approval",
            ceiling,
        )
    return Decision("approval_required", "P4 exploit validation requires a per-action owner approval", ceiling)
