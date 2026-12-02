"""Authorization manifest v2 (targets-and-testing-policies §4, §5.6, §6; POL-04…09, NET, APR).

v2 adds environments with policy ceilings, a separate production authorization, P5 pre-authorized
rules, approval defaults and a destination policy. Ceilings above the v1 code constants are
rejected at parse time, so an invalid authorization can never be recorded. v1 manifests stay
valid for M1 behaviour (``safe_framework.policy.manifest``).
"""

from __future__ import annotations

from datetime import timedelta
from enum import StrEnum
from typing import Literal

from pydantic import Field, model_validator

from safe_framework.schemas.common import (
    AwareDatetime,
    EnvironmentClass,
    IsolationLevel,
    Name,
    PolicyLevel,
    ShortText,
    StrictModel,
    sha256_of,
)
from safe_framework.schemas.network import SAFE_METHODS, DestinationPolicy
from safe_framework.schemas.policy import PRODUCTION_MAX_POLICY, environment_ceiling


class TechniqueClass(StrEnum):
    """Validation technique classes a P5 rule may pre-authorize. Destructive classes exist only so
    that they can be named and refused (POL-09)."""

    READ_ONLY_PROOF = "read_only_proof"
    INJECTION_CANARY = "injection_canary"
    AUTHZ_BYPASS_TEST_IDENTITY = "authz_bypass_test_identity"
    SSRF_INTERNAL_CANARY = "ssrf_internal_canary"
    PATH_TRAVERSAL_CANARY_FILE = "path_traversal_canary_file"
    DESERIALIZATION_CANARY = "deserialization_canary"
    COMMAND_EXECUTION_CANARY = "command_execution_canary"
    # --- never offered in v1 ---
    DATA_DESTRUCTION = "data_destruction"
    DENIAL_OF_SERVICE = "denial_of_service"
    PERSISTENCE = "persistence"
    LATERAL_MOVEMENT = "lateral_movement"
    CREDENTIAL_HARVESTING = "credential_harvesting"


DESTRUCTIVE_TECHNIQUES = frozenset(
    {
        TechniqueClass.DATA_DESTRUCTION,
        TechniqueClass.DENIAL_OF_SERVICE,
        TechniqueClass.PERSISTENCE,
        TechniqueClass.LATERAL_MOVEMENT,
        TechniqueClass.CREDENTIAL_HARVESTING,
    }
)


class ManifestTargetV2(StrictModel):
    name: Name
    target_identity_id: str | None = Field(default=None, max_length=80)
    locator: str = Field(min_length=1, max_length=1024)


class EnvironmentAuthorization(StrictModel):
    id: Name
    environment_class: EnvironmentClass
    isolation_level: IsolationLevel | None = None
    disposable: bool = False
    digest_pinned: bool = False
    synthetic_data: bool = False
    policy_ceiling: PolicyLevel
    targets: tuple[Name, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _ceiling(self) -> EnvironmentAuthorization:
        if (self.environment_class is EnvironmentClass.MACOS_NATIVE) != (self.isolation_level is not None):
            raise ValueError("an isolation level is required for, and only for, macOS environments")
        if self.environment_class is EnvironmentClass.PRODUCTION and self.disposable:
            raise ValueError("production is never disposable")
        code_ceiling = environment_ceiling(
            self.environment_class,
            isolation=self.isolation_level,
            disposable=self.disposable,
            digest_pinned=self.digest_pinned,
            synthetic_data=self.synthetic_data,
        )
        if self.policy_ceiling.rank > code_ceiling.rank:
            raise ValueError(
                f"policy ceiling {self.policy_ceiling.value} exceeds the v1 code ceiling {code_ceiling.value} for "
                f"{self.environment_class.value}"
                + (f" at isolation {self.isolation_level.value}" if self.isolation_level else "")
                + " (POL-04/06)"
            )
        return self


class ProductionAuthorization(StrictModel):
    """POL-05/06/07: separate from the ordinary manifest; P1/P2 only in v1."""

    hosts: tuple[str, ...] = Field(min_length=1)
    owner_attestation: Literal[True]
    attestation_statement: str = Field(min_length=20, max_length=2000)
    window_start: AwareDatetime
    window_end: AwareDatetime
    max_requests_per_second: float = Field(default=1.0, gt=0, le=1.0)
    allowed_checks: tuple[Name, ...] = Field(min_length=1)
    policy_ceiling: PolicyLevel = PolicyLevel.P1
    contact: ShortText
    abort_procedure: str = Field(min_length=10, max_length=2000)
    real_user_accounts_excluded: Literal[True]
    stop_on_error_burst: Literal[True] = True

    @model_validator(mode="after")
    def _limits(self) -> ProductionAuthorization:
        if self.policy_ceiling.rank > PRODUCTION_MAX_POLICY.rank:
            raise ValueError("production testing is limited to P1/P2 in v1 (POL-06)")
        if self.window_end <= self.window_start:
            raise ValueError("production window must end after it starts")
        if self.window_end - self.window_start > timedelta(days=7):
            raise ValueError("production windows are at most 7 days")
        return self


class P5Rule(StrictModel):
    """POL-08: bounds for autonomous validation in disposable environments only."""

    id: Name
    environment_id: Name
    technique_classes: frozenset[TechniqueClass] = Field(min_length=1)
    targets: tuple[Name, ...] = Field(min_length=1)
    max_actions: int = Field(ge=1, le=500)
    data_constraints: str = Field(min_length=5, max_length=1000)
    window_start: AwareDatetime
    window_end: AwareDatetime
    stop_conditions: tuple[ShortText, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _bounds(self) -> P5Rule:
        destructive = self.technique_classes & DESTRUCTIVE_TECHNIQUES
        if destructive:
            raise ValueError(
                "destructive technique classes are not offered in v1 (POL-09): "
                + ", ".join(sorted(t.value for t in destructive))
            )
        if self.window_end <= self.window_start:
            raise ValueError("P5 rule window must end after it starts")
        return self


class ApprovalDefaults(StrictModel):
    expiry_seconds: int = Field(default=3600, ge=60, le=86400)
    max_executions: int = Field(default=1, ge=1, le=5)


class AuthorizationManifestV2(StrictModel):
    schema_version: Literal[2] = 2
    scope: str = Field(min_length=1, max_length=2000)
    authorized_by: ShortText
    authorized_at: AwareDatetime
    valid_until: AwareDatetime
    targets: tuple[ManifestTargetV2, ...] = Field(min_length=1)
    environments: tuple[EnvironmentAuthorization, ...] = ()
    production_authorization: ProductionAuthorization | None = None
    p5_rules: tuple[P5Rule, ...] = ()
    approval_defaults: ApprovalDefaults = Field(default_factory=ApprovalDefaults)
    destinations: DestinationPolicy | None = None
    max_requests_per_second: float = Field(default=5.0, gt=0, le=100)

    @model_validator(mode="after")
    def _consistent(self) -> AuthorizationManifestV2:
        if self.valid_until <= self.authorized_at:
            raise ValueError("valid_until must be after authorized_at")
        names = [t.name for t in self.targets]
        if len(set(names)) != len(names):
            raise ValueError("duplicate target names")
        env_by_id = {e.id: e for e in self.environments}
        if len(env_by_id) != len(self.environments):
            raise ValueError("duplicate environment ids")
        for e in self.environments:
            unknown = set(e.targets) - set(names)
            if unknown:
                raise ValueError(f"environment {e.id} names unknown targets: {sorted(unknown)}")
        prod_envs = [e for e in self.environments if e.environment_class is EnvironmentClass.PRODUCTION]
        if prod_envs and self.production_authorization is None:
            raise ValueError("production environments require a separate production_authorization (POL-05)")
        if self.production_authorization is not None:
            pa = self.production_authorization
            if not prod_envs:
                raise ValueError("production_authorization given without a production environment")
            for e in prod_envs:
                if e.policy_ceiling.rank > pa.policy_ceiling.rank:
                    raise ValueError("production environment ceiling exceeds the production authorization")
            if pa.window_start < self.authorized_at or pa.window_end > self.valid_until:
                raise ValueError("production window must lie inside the manifest validity")
        for rule in self.p5_rules:
            env = env_by_id.get(rule.environment_id)
            if env is None:
                raise ValueError(f"P5 rule {rule.id} names an unknown environment")
            if env.policy_ceiling is not PolicyLevel.P5:
                raise ValueError(
                    f"P5 rule {rule.id}: P5 is only available in disposable, digest-pinned environments with "
                    "synthetic data (or macOS I3) whose ceiling is P5"
                )
            if not set(rule.targets) <= set(env.targets):
                raise ValueError(f"P5 rule {rule.id} names targets outside its environment")
            if rule.window_start < self.authorized_at or rule.window_end > self.valid_until:
                raise ValueError(f"P5 rule {rule.id} window must lie inside the manifest validity")
        if self.destinations is not None:
            env_targets = {t: e for e in self.environments for t in e.targets}
            for d in self.destinations.destinations:
                if d.target_name not in names:
                    raise ValueError(f"destination for unknown target {d.target_name}")
                env = env_targets.get(d.target_name)
                if env is not None and env.environment_class is EnvironmentClass.PRODUCTION:
                    if not d.methods <= SAFE_METHODS:
                        raise ValueError("production destinations allow safe methods only (POL-07)")
                    pa_hosts = self.production_authorization.hosts if self.production_authorization else ()
                    if d.host not in {h.lower() for h in pa_hosts}:
                        raise ValueError("production destination host is not named in the production authorization")
        return self

    def sha256(self) -> str:
        return sha256_of(self.model_dump(mode="json"))

    def environment_for(self, target_name: str) -> EnvironmentAuthorization | None:
        return next((e for e in self.environments if target_name in e.targets), None)
