"""Capabilities, aggressiveness policies, environment ceilings and risk-proportional isolation.

Code constants here are the v1 limits that configuration can never raise (POL-04/06, ISO-01…03).
The effective-plan computation is pure: it decides what *may* run and records why everything else
is NOT TESTED. Nothing in M2 runs a capability; every entry also states the milestone that makes
it operational.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from pydantic import Field, model_validator

from safe_framework.schemas.common import (
    Depth,
    EnvironmentClass,
    IsolationLevel,
    Name,
    OperationRiskClass,
    PolicyLevel,
    StrictModel,
    TargetKind,
    policy_min,
)


class Capability(StrEnum):
    SAST = "sast"
    SCA = "sca"
    SECRETS = "secrets"
    IAC_CONFIG = "iac_config"
    CONTAINER_SCANNING = "container_scanning"
    AI_WHITEBOX_REVIEW = "ai_whitebox_review"
    DAST_PASSIVE = "dast_passive"
    DAST_ACTIVE = "dast_active"
    API_SECURITY = "api_security"
    IAST = "iast"
    FUZZING = "fuzzing"
    AI_ADVERSARIAL = "ai_adversarial"
    EXPLOIT_VALIDATION = "exploit_validation"
    SECURITY_REGRESSION = "security_regression"


@dataclass(frozen=True)
class CapabilitySpec:
    capability: Capability
    interacts_with_running_target: bool
    target_kinds: frozenset[TargetKind]
    minimum_policy: PolicyLevel | None  # None: static capability, not governed by aggressiveness
    production_allowed: bool
    risk_class: OperationRiskClass
    milestone: str


K = TargetKind
_REPO = frozenset({K.SOURCE_REPOSITORY, K.GIT_REVISION})
_STATIC_ALL = _REPO | {K.ARTIFACT, K.CONTAINER_IMAGE}
_R0 = OperationRiskClass.R0_INSPECT

CAPABILITIES: Final[dict[Capability, CapabilitySpec]] = {
    s.capability: s
    for s in (
        CapabilitySpec(Capability.SAST, False, _REPO, None, False, _R0, "M3"),
        CapabilitySpec(Capability.SCA, False, _STATIC_ALL, None, False, _R0, "M3"),
        CapabilitySpec(Capability.SECRETS, False, _STATIC_ALL, None, False, _R0, "M3"),
        CapabilitySpec(Capability.IAC_CONFIG, False, _STATIC_ALL, None, False, _R0, "M3"),
        CapabilitySpec(
            Capability.CONTAINER_SCANNING,
            False,
            frozenset({K.CONTAINER_IMAGE, K.ISOLATED_REPLICA}),
            None,
            False,
            _R0,
            "M3",
        ),
        CapabilitySpec(Capability.AI_WHITEBOX_REVIEW, False, _REPO, None, False, _R0, "M4"),
        CapabilitySpec(
            Capability.DAST_PASSIVE,
            True,
            frozenset({K.ISOLATED_REPLICA, K.STAGING_ENVIRONMENT, K.PRODUCTION_ENVIRONMENT, K.MACOS_APP_ISOLATED}),
            PolicyLevel.P1,
            True,
            OperationRiskClass.R1_OBSERVE,
            "M5",
        ),
        CapabilitySpec(
            Capability.DAST_ACTIVE,
            True,
            frozenset({K.ISOLATED_REPLICA, K.STAGING_ENVIRONMENT}),
            PolicyLevel.P3,
            False,
            OperationRiskClass.R2_PROBE,
            "M5",
        ),
        CapabilitySpec(
            Capability.API_SECURITY,
            True,
            frozenset({K.ISOLATED_REPLICA, K.STAGING_ENVIRONMENT, K.PRODUCTION_ENVIRONMENT}),
            PolicyLevel.P2,
            True,
            OperationRiskClass.R1_OBSERVE,
            "M5",
        ),
        CapabilitySpec(
            Capability.IAST,
            True,
            frozenset({K.ISOLATED_REPLICA, K.MACOS_APP_ISOLATED}),
            PolicyLevel.P2,
            False,
            OperationRiskClass.R2_PROBE,
            "M5",
        ),
        CapabilitySpec(
            Capability.FUZZING,
            True,
            frozenset({K.ISOLATED_REPLICA, K.MACOS_APP_ISOLATED, K.ARTIFACT}),
            PolicyLevel.P3,
            False,
            OperationRiskClass.R2_PROBE,
            "M5",
        ),
        CapabilitySpec(
            Capability.AI_ADVERSARIAL,
            True,
            frozenset({K.ISOLATED_REPLICA, K.STAGING_ENVIRONMENT, K.MACOS_APP_ISOLATED}),
            PolicyLevel.P3,
            False,
            OperationRiskClass.R2_PROBE,
            "M5",
        ),
        CapabilitySpec(
            Capability.EXPLOIT_VALIDATION,
            True,
            frozenset({K.ISOLATED_REPLICA, K.STAGING_ENVIRONMENT, K.MACOS_APP_ISOLATED}),
            PolicyLevel.P4,
            False,
            OperationRiskClass.R3_VALIDATE,
            "M5",
        ),
        CapabilitySpec(
            Capability.SECURITY_REGRESSION,
            True,
            frozenset({K.ISOLATED_REPLICA, K.MACOS_APP_ISOLATED, K.SOURCE_REPOSITORY}),
            PolicyLevel.P2,
            False,
            OperationRiskClass.R1_OBSERVE,
            "M5",
        ),
    )
}

# --------------------------------------------------------------------------- v1 code constants

#: Production is limited to passive and non-invasive checks in v1 (POL-06). Not configurable.
PRODUCTION_MAX_POLICY: Final = PolicyLevel.P2
#: Staging may host P4 (approved, per action) but never P5 in v1 (shared state is possible).
STAGING_MAX_POLICY: Final = PolicyLevel.P4

_MACOS_CEILING: Final[dict[IsolationLevel, PolicyLevel]] = {
    IsolationLevel.I0: PolicyLevel.P2,
    IsolationLevel.I1: PolicyLevel.P2,
    IsolationLevel.I2: PolicyLevel.P3,
    IsolationLevel.I3: PolicyLevel.P5,
}
_MACOS_DEFAULT: Final[dict[IsolationLevel, PolicyLevel]] = {
    IsolationLevel.I0: PolicyLevel.P1,
    IsolationLevel.I1: PolicyLevel.P1,
    IsolationLevel.I2: PolicyLevel.P2,
    IsolationLevel.I3: PolicyLevel.P2,
}

#: Minimum macOS isolation per operation risk class (ISO-01…03). R0 never needs isolation (no VM).
MIN_MACOS_ISOLATION: Final[dict[OperationRiskClass, IsolationLevel | None]] = {
    OperationRiskClass.R0_INSPECT: None,
    OperationRiskClass.R1_OBSERVE: IsolationLevel.I1,
    OperationRiskClass.R2_PROBE: IsolationLevel.I2,
    OperationRiskClass.R3_VALIDATE: IsolationLevel.I3,
}

#: Environments that may host each server-side risk class (production: observe only).
SERVER_ENVIRONMENTS_FOR_RISK: Final[dict[OperationRiskClass, frozenset[EnvironmentClass]]] = {
    OperationRiskClass.R0_INSPECT: frozenset(EnvironmentClass),
    OperationRiskClass.R1_OBSERVE: frozenset(
        {EnvironmentClass.ISOLATED_REPLICA, EnvironmentClass.STAGING, EnvironmentClass.PRODUCTION}
    ),
    OperationRiskClass.R2_PROBE: frozenset({EnvironmentClass.ISOLATED_REPLICA, EnvironmentClass.STAGING}),
    OperationRiskClass.R3_VALIDATE: frozenset({EnvironmentClass.ISOLATED_REPLICA, EnvironmentClass.STAGING}),
}


def risk_class_for_policy(level: PolicyLevel) -> OperationRiskClass:
    if level.rank <= 2:
        return OperationRiskClass.R1_OBSERVE
    if level is PolicyLevel.P3:
        return OperationRiskClass.R2_PROBE
    return OperationRiskClass.R3_VALIDATE


def environment_ceiling(
    env: EnvironmentClass,
    *,
    isolation: IsolationLevel | None = None,
    disposable: bool = False,
    digest_pinned: bool = False,
    synthetic_data: bool = False,
) -> PolicyLevel:
    """Highest policy the environment may ever host (code constant; POL-04/06)."""
    if env is EnvironmentClass.PRODUCTION:
        return PRODUCTION_MAX_POLICY
    if env is EnvironmentClass.STAGING:
        return STAGING_MAX_POLICY
    if env is EnvironmentClass.MACOS_NATIVE:
        if isolation is None:
            raise ValueError("macOS environments require an isolation level")
        ceiling = _MACOS_CEILING[isolation]
        if ceiling is PolicyLevel.P5 and not (disposable and digest_pinned):
            return PolicyLevel.P4
        return ceiling
    # isolated replica: P5 only when disposable, digest-pinned and seeded with synthetic data
    return PolicyLevel.P5 if (disposable and digest_pinned and synthetic_data) else PolicyLevel.P4


def environment_default(env: EnvironmentClass, *, isolation: IsolationLevel | None = None) -> PolicyLevel:
    if env in (EnvironmentClass.PRODUCTION, EnvironmentClass.STAGING):
        return PolicyLevel.P1
    if env is EnvironmentClass.MACOS_NATIVE:
        if isolation is None:
            raise ValueError("macOS environments require an isolation level")
        return _MACOS_DEFAULT[isolation]
    return PolicyLevel.P2


def isolation_sufficient(risk: OperationRiskClass, isolation: IsolationLevel | None) -> bool:
    required = MIN_MACOS_ISOLATION[risk]
    if required is None:
        return True
    return isolation is not None and isolation.rank >= required.rank


class OperationSpec(StrictModel):
    """A planned operation's risk classification (ISO-01/02)."""

    name: Name
    risk_class: OperationRiskClass
    executes_target_code: bool
    modifies_target_state: bool = False
    description: str = Field(default="", max_length=500)

    @model_validator(mode="after")
    def _classification_consistent(self) -> OperationSpec:
        if self.risk_class is OperationRiskClass.R0_INSPECT and (
            self.executes_target_code or self.modifies_target_state
        ):
            raise ValueError("an operation that executes target code or changes target state is never R0_inspect")
        return self


# ------------------------------------------------------------------------- effective plan


class ExclusionReason(StrEnum):
    NOT_APPLICABLE_TO_TARGET_KIND = "not_applicable_to_target_kind"
    POLICY_BELOW_MINIMUM = "policy_below_minimum"
    ENVIRONMENT_CEILING = "environment_ceiling"
    MANIFEST_CEILING = "manifest_ceiling"
    PRODUCTION_V1_RESTRICTION = "production_v1_restriction"
    ISOLATION_INSUFFICIENT = "isolation_insufficient"
    NOT_AUTHORIZED = "not_authorized"
    NOT_IMPLEMENTED_IN_THIS_BUILD = "not_implemented_in_this_build"


class PlanTarget(StrictModel):
    target_identity_id: str = Field(min_length=1, max_length=80)
    kind: TargetKind
    environment_class: EnvironmentClass | None = None
    isolation_level: IsolationLevel | None = None
    environment_ceiling: PolicyLevel | None = None
    manifest_ceiling: PolicyLevel | None = None
    authorized: bool = True


class PlanEntry(StrictModel):
    capability: Capability
    target_identity_id: str
    permitted: bool
    effective_policy: PolicyLevel | None
    reasons: tuple[ExclusionReason, ...] = ()
    operational_in_milestone: str
    #: True only when the capability is permitted *and* implemented in this build.
    runs_in_this_build: bool

    @property
    def coverage_state(self) -> str:
        return "PLANNED" if self.runs_in_this_build else "NOT_TESTED"


#: M3: deterministic static scanners run (sandboxed). IAC_CONFIG covers SAFE's macOS Info.plist,
#: entitlement, code-signature, launchd and shell-script configuration checks only (no Terraform,
#: Kubernetes or cloud IaC rules yet); every other capability is NOT TESTED in this build.
IMPLEMENTED_CAPABILITIES: Final[frozenset[Capability]] = frozenset(
    {Capability.SAST, Capability.SCA, Capability.SECRETS, Capability.IAC_CONFIG}
)


def plan_entry(capability: Capability, target: PlanTarget, selected_policy: PolicyLevel) -> PlanEntry:
    spec = CAPABILITIES[capability]
    reasons: list[ExclusionReason] = []
    effective: PolicyLevel | None = None
    if target.kind not in spec.target_kinds:
        if target.kind is TargetKind.PRODUCTION_ENVIRONMENT and spec.interacts_with_running_target:
            # Name the real reason: the v1 production limit, not "not applicable".
            reasons.append(ExclusionReason.PRODUCTION_V1_RESTRICTION)
        else:
            reasons.append(ExclusionReason.NOT_APPLICABLE_TO_TARGET_KIND)
    if not target.authorized:
        reasons.append(ExclusionReason.NOT_AUTHORIZED)
    env = target.environment_class
    if spec.minimum_policy is not None and target.kind in spec.target_kinds:
        caps = [selected_policy]
        if spec.minimum_policy.rank > selected_policy.rank:
            reasons.append(ExclusionReason.POLICY_BELOW_MINIMUM)
        if env is not None:
            env_ceiling = target.environment_ceiling or environment_ceiling(env, isolation=target.isolation_level)
            caps.append(env_ceiling)
            is_prod = env is EnvironmentClass.PRODUCTION
            if is_prod and not spec.production_allowed:
                reasons.append(ExclusionReason.PRODUCTION_V1_RESTRICTION)
            if spec.minimum_policy.rank > env_ceiling.rank:
                reasons.append(
                    ExclusionReason.PRODUCTION_V1_RESTRICTION if is_prod else ExclusionReason.ENVIRONMENT_CEILING
                )
            if env is EnvironmentClass.MACOS_NATIVE:
                if not isolation_sufficient(spec.risk_class, target.isolation_level):
                    reasons.append(ExclusionReason.ISOLATION_INSUFFICIENT)
            elif env not in SERVER_ENVIRONMENTS_FOR_RISK[spec.risk_class]:
                reasons.append(
                    ExclusionReason.PRODUCTION_V1_RESTRICTION if is_prod else ExclusionReason.ENVIRONMENT_CEILING
                )
        if target.manifest_ceiling is not None:
            caps.append(target.manifest_ceiling)
            if spec.minimum_policy.rank > target.manifest_ceiling.rank:
                reasons.append(ExclusionReason.MANIFEST_CEILING)
        effective = policy_min(*caps)
    permitted = not reasons
    implemented = capability in IMPLEMENTED_CAPABILITIES
    if permitted and not implemented:
        reasons.append(ExclusionReason.NOT_IMPLEMENTED_IN_THIS_BUILD)
    return PlanEntry(
        capability=capability,
        target_identity_id=target.target_identity_id,
        permitted=permitted,
        effective_policy=effective if permitted else None,
        reasons=tuple(dict.fromkeys(reasons)),
        operational_in_milestone=spec.milestone,
        runs_in_this_build=permitted and implemented,
    )


def compute_effective_plan(
    capabilities: frozenset[Capability] | set[Capability],
    targets: tuple[PlanTarget, ...] | list[PlanTarget],
    selected_policy: PolicyLevel,
) -> tuple[PlanEntry, ...]:
    """Selection ∩ applicability ∩ policy ∩ environment ceiling ∩ authorization (CAP-02/03)."""
    return tuple(
        plan_entry(cap, t, selected_policy)
        for cap in sorted(capabilities, key=lambda c: list(Capability).index(c))
        for t in targets
    )


class TestingConfiguration(StrictModel):
    """Four independent axes (§1). Depth never raises policy; policy never widens the manifest."""

    __test__ = False  # not a pytest test class

    depth: Depth
    capabilities: frozenset[Capability] = Field(min_length=1)
    policy: PolicyLevel
    effective_ceiling: PolicyLevel
    ceiling_source: str = Field(pattern=r"^(selected|environment|manifest)$")
    plan: tuple[PlanEntry, ...] = ()

    @model_validator(mode="after")
    def _ceiling(self) -> TestingConfiguration:
        if self.effective_ceiling.rank > self.policy.rank:
            raise ValueError("effective ceiling can never exceed the selected policy")
        if self.ceiling_source == "selected" and self.effective_ceiling is not self.policy:
            raise ValueError("ceiling_source 'selected' requires effective_ceiling == policy")
        for entry in self.plan:
            if entry.capability not in self.capabilities:
                raise ValueError(f"plan entry for unselected capability {entry.capability.value}")
            if entry.effective_policy is not None and entry.effective_policy.rank > self.effective_ceiling.rank:
                raise ValueError("a plan entry exceeds the effective ceiling")
        return self
