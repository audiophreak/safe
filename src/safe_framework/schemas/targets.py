"""Target identities, assessment targets, runtime environments, differences and correlation.

Design: targets-and-testing-policies §2 and §6; requirements TGT-01…10, ENV-01…05, EVD-07…09.
Mutable references (branch and tag names, image tags, URLs, DNS names) are *locators*; only content
identities (commit object ids, SHA-256 digests, fingerprints) are identities.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator

from safe_framework.schemas.common import (
    AwareDatetime,
    DataClassification,
    EntityId,
    EnvironmentClass,
    GitObjectId,
    IsolationLevel,
    Name,
    OciDigest,
    Sha256Hex,
    ShortText,
    StrictModel,
    TargetKind,
    TargetRole,
    ValueSource,
)

Locator = Annotated[str, Field(min_length=1, max_length=1024)]


def _http_url(v: str) -> str:
    parts = urlsplit(v)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("must be an absolute http(s) URL")
    if parts.username or parts.password:
        raise ValueError("URLs must not embed credentials")
    return v


# --------------------------------------------------------------------- per-kind identities


class SourceRepositoryIdentity(StrictModel):
    kind: Literal[TargetKind.SOURCE_REPOSITORY] = TargetKind.SOURCE_REPOSITORY
    st_dev: int = Field(ge=0)
    st_ino: int = Field(ge=0)
    commit: GitObjectId
    tree: GitObjectId
    snapshot_manifest_sha256: Sha256Hex


class SignatureStatus(StrEnum):
    UNSIGNED = "unsigned"
    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    INVALID = "invalid"


class GitRevisionIdentity(StrictModel):
    kind: Literal[TargetKind.GIT_REVISION] = TargetKind.GIT_REVISION
    commit: GitObjectId
    tag_object: GitObjectId | None = None
    signature_status: SignatureStatus = SignatureStatus.UNSIGNED
    snapshot_manifest_sha256: Sha256Hex | None = None


class NotarizationStatus(StrEnum):
    STAPLED = "stapled"
    ONLINE_VERIFIED = "online_verified"
    NOT_NOTARIZED = "not_notarized"
    UNKNOWN = "unknown"


class CodeSignature(StrictModel):
    team_id: str | None = Field(default=None, pattern=r"^[A-Z0-9]{10}$")
    cdhash: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")
    entitlements_sha256: Sha256Hex | None = None
    ad_hoc: bool = False
    hardened_runtime: bool | None = None
    notarization: NotarizationStatus = NotarizationStatus.UNKNOWN


class ArtifactFile(StrictModel):
    name: str = Field(min_length=1, max_length=255)
    sha256: Sha256Hex
    size_bytes: int = Field(ge=0)


class ArtifactIdentity(StrictModel):
    kind: Literal[TargetKind.ARTIFACT] = TargetKind.ARTIFACT
    files: tuple[ArtifactFile, ...] = Field(min_length=1)
    file_type: str = Field(min_length=1, max_length=80)
    version: str | None = Field(default=None, max_length=80)
    code_signature: CodeSignature | None = None
    provenance_attestation_sha256: Sha256Hex | None = None


class ContainerImageIdentity(StrictModel):
    kind: Literal[TargetKind.CONTAINER_IMAGE] = TargetKind.CONTAINER_IMAGE
    manifest_digest: OciDigest
    platform: str = Field(pattern=r"^[a-z0-9]+/[a-z0-9]+(?:/[a-z0-9]+)?$")
    config_digest: OciDigest | None = None
    sbom_digest: OciDigest | None = None
    provenance_verified: bool = False


class IsolatedReplicaIdentity(StrictModel):
    kind: Literal[TargetKind.ISOLATED_REPLICA] = TargetKind.ISOLATED_REPLICA
    image_digests: dict[Name, OciDigest] = Field(min_length=1)
    deployment_manifest_sha256: Sha256Hex
    runtime_config_fingerprint: Sha256Hex
    synthetic_data_set_id: Name
    network_policy_id: Name


class StagingEnvironmentIdentity(StrictModel):
    kind: Literal[TargetKind.STAGING_ENVIRONMENT] = TargetKind.STAGING_ENVIRONMENT
    base_urls: tuple[str, ...] = Field(min_length=1)
    resolved_addresses: tuple[str, ...] = ()
    tls_certificate_sha256: Sha256Hex | None = None
    build_id_sha256: Sha256Hex
    non_production_attestation: Literal[True]

    @field_validator("base_urls")
    @classmethod
    def _urls(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_http_url(u) for u in v)


class ProductionEnvironmentIdentity(StrictModel):
    kind: Literal[TargetKind.PRODUCTION_ENVIRONMENT] = TargetKind.PRODUCTION_ENVIRONMENT
    base_urls: tuple[str, ...] = Field(min_length=1)
    resolved_addresses: tuple[str, ...] = ()
    tls_certificate_sha256: Sha256Hex
    build_id_sha256: Sha256Hex
    production_authorization_sha256: Sha256Hex

    @field_validator("base_urls")
    @classmethod
    def _https_only(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        v = tuple(_http_url(u) for u in v)
        if any(urlsplit(u).scheme != "https" for u in v):
            raise ValueError("production targets must use https")
        return v


class MacOSAppIdentity(StrictModel):
    kind: Literal[TargetKind.MACOS_APP_ISOLATED] = TargetKind.MACOS_APP_ISOLATED
    bundle_sha256: Sha256Hex
    code_signature: CodeSignature
    build_commit: GitObjectId | None = None
    isolation_level: IsolationLevel
    vm_image_digest: Sha256Hex | None = None

    @model_validator(mode="after")
    def _vm(self) -> MacOSAppIdentity:
        if self.isolation_level is IsolationLevel.I3 and self.vm_image_digest is None:
            raise ValueError("isolation level I3 requires the disposable VM image digest")
        if self.isolation_level is not IsolationLevel.I3 and self.vm_image_digest is not None:
            raise ValueError("vm_image_digest is only meaningful for isolation level I3")
        return self


KindIdentity = Annotated[
    SourceRepositoryIdentity
    | GitRevisionIdentity
    | ArtifactIdentity
    | ContainerImageIdentity
    | IsolatedReplicaIdentity
    | StagingEnvironmentIdentity
    | ProductionEnvironmentIdentity
    | MacOSAppIdentity,
    Field(discriminator="kind"),
]

ENVIRONMENT_OF_KIND: dict[TargetKind, EnvironmentClass | None] = {
    TargetKind.SOURCE_REPOSITORY: None,
    TargetKind.GIT_REVISION: None,
    TargetKind.ARTIFACT: None,
    TargetKind.CONTAINER_IMAGE: None,
    TargetKind.ISOLATED_REPLICA: EnvironmentClass.ISOLATED_REPLICA,
    TargetKind.STAGING_ENVIRONMENT: EnvironmentClass.STAGING,
    TargetKind.PRODUCTION_ENVIRONMENT: EnvironmentClass.PRODUCTION,
    TargetKind.MACOS_APP_ISOLATED: EnvironmentClass.MACOS_NATIVE,
}


class OwnershipAttestation(StrictModel):
    attested_by: ShortText
    attested_at: AwareDatetime
    statement: str = Field(min_length=10, max_length=2000)


class VerificationMethod(StrEnum):
    LOCAL_GIT_OBJECTS = "local_git_objects"
    FILE_HASH = "file_hash"
    REGISTRY_DIGEST = "registry_digest"
    RUNTIME_FINGERPRINT = "runtime_fingerprint"
    CODE_SIGNATURE = "code_signature"
    OPERATOR_DECLARATION = "operator_declaration"


class TargetIdentity(StrictModel):
    """TGT-01/02: one immutable identity of one target, with the locator used to reach it."""

    id: EntityId
    display_name: ShortText
    locator: Locator
    identity: KindIdentity
    ownership: OwnershipAttestation
    data_classification: DataClassification
    recorded_at: AwareDatetime
    verification_method: VerificationMethod

    @property
    def kind(self) -> TargetKind:
        return self.identity.kind

    @property
    def environment_class(self) -> EnvironmentClass | None:
        return ENVIRONMENT_OF_KIND[self.identity.kind]

    @field_validator("locator")
    @classmethod
    def _no_secrets_in_locator(cls, v: str) -> str:
        if "://" in v and (urlsplit(v).username or urlsplit(v).password):
            raise ValueError("locators must not embed credentials")
        return v

    @model_validator(mode="after")
    def _identity_consistent(self) -> TargetIdentity:
        ident = self.identity
        if isinstance(ident, ContainerImageIdentity) and "@sha256:" in self.locator:
            pinned = "sha256:" + self.locator.rsplit("@sha256:", 1)[1]
            if pinned != ident.manifest_digest:
                raise ValueError("locator digest differs from the recorded manifest digest")
        if self.verification_method is VerificationMethod.OPERATOR_DECLARATION and ident.kind in (
            TargetKind.GIT_REVISION,
            TargetKind.ARTIFACT,
            TargetKind.CONTAINER_IMAGE,
        ):
            raise ValueError("content identities must be verified from content, not by declaration")
        if self.data_classification is DataClassification.PRODUCTION_DATA and ident.kind is TargetKind.ISOLATED_REPLICA:
            raise ValueError("isolated replicas never hold production data (TGT-05)")
        return self


ROLE_KINDS: dict[TargetRole, frozenset[TargetKind]] = {
    TargetRole.SOURCE: frozenset({TargetKind.SOURCE_REPOSITORY, TargetKind.GIT_REVISION}),
    TargetRole.BUILD: frozenset({TargetKind.ARTIFACT, TargetKind.CONTAINER_IMAGE}),
    TargetRole.RUNTIME: frozenset(
        {
            TargetKind.ISOLATED_REPLICA,
            TargetKind.STAGING_ENVIRONMENT,
            TargetKind.PRODUCTION_ENVIRONMENT,
            TargetKind.MACOS_APP_ISOLATED,
        }
    ),
    TargetRole.REFERENCE: frozenset(TargetKind),
}


class AssessmentTarget(StrictModel):
    assessment_id: EntityId
    target_identity_id: EntityId
    role: TargetRole


class AssessmentTargetSet(StrictModel):
    """TGT-03: the authorized targets of one assessment with their roles."""

    assessment_id: EntityId
    identities: tuple[TargetIdentity, ...] = Field(min_length=1)
    targets: tuple[AssessmentTarget, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _roles(self) -> AssessmentTargetSet:
        by_id = {i.id: i for i in self.identities}
        if len(by_id) != len(self.identities):
            raise ValueError("duplicate target identity ids")
        seen: set[tuple[str, TargetRole]] = set()
        for t in self.targets:
            if t.assessment_id != self.assessment_id:
                raise ValueError("assessment target belongs to another assessment")
            ident = by_id.get(t.target_identity_id)
            if ident is None:
                raise ValueError(f"unknown target identity {t.target_identity_id}")
            if ident.kind not in ROLE_KINDS[t.role]:
                raise ValueError(f"role {t.role.value} is not valid for target kind {ident.kind.value}")
            key = (t.target_identity_id, t.role)
            if key in seen:
                raise ValueError("duplicate (target, role)")
            seen.add(key)
        return self


# --------------------------------------------------------------------- runtime environments


class DataSetKind(StrEnum):
    SYNTHETIC = "synthetic"
    MASKED = "masked"
    PRODUCTION = "production"


class IntegrationMode(StrEnum):
    LIVE = "live"
    MOCKED = "mocked"
    DISABLED = "disabled"


class CredentialsKind(StrEnum):
    DISPOSABLE = "disposable"
    SHARED = "shared"
    NONE = "none"


class ResourceKind(StrEnum):
    CONTAINER = "container"
    NETWORK = "network"
    VOLUME = "volume"
    VM = "vm"
    VM_SNAPSHOT = "vm_snapshot"
    USER_ACCOUNT = "user_account"
    CREDENTIAL = "credential"
    FILE_TREE = "file_tree"


class InventoryEntry(StrictModel):
    """ENV-01: recorded durably *before* the resource exists."""

    resource_kind: ResourceKind
    resource_id: str = Field(min_length=1, max_length=200)
    labels: dict[str, str] = Field(default_factory=dict)
    recorded_at: AwareDatetime
    created_at: AwareDatetime | None = None
    destroyed_at: AwareDatetime | None = None
    verified_absent: bool = False

    @model_validator(mode="after")
    def _order(self) -> InventoryEntry:
        if self.created_at is not None and self.created_at < self.recorded_at:
            raise ValueError("inventory entry must be recorded before the resource is created (ENV-01)")
        if self.destroyed_at is not None and (self.created_at is None or self.destroyed_at < self.created_at):
            raise ValueError("destroyed_at requires an earlier created_at")
        if self.verified_absent and self.created_at is not None and self.destroyed_at is None:
            raise ValueError("verified_absent requires destroyed_at for a created resource")
        return self


class Baseline(StrictModel):
    snapshot_id: str = Field(min_length=1, max_length=200)
    fingerprint_sha256: Sha256Hex
    recorded_at: AwareDatetime


class ResetRecord(StrictModel):
    at: AwareDatetime
    reason: str = Field(pattern=r"^(requires_clean_state|after_state_modification|recovery|operator)$")
    verified_fingerprint_sha256: Sha256Hex


class LifecycleState(StrEnum):
    PLANNED = "planned"
    PROVISIONING = "provisioning"
    BASELINE_RECORDED = "baseline_recorded"
    IN_USE = "in_use"
    RESETTING = "resetting"
    RECOVERING = "recovering"
    CLEANING = "cleaning"
    CLEANED = "cleaned"
    CLEANUP_FAILED = "cleanup_failed"


class EnvironmentLifecycle(StrictModel):
    """ENV-01…05: provision → baseline → (reset)* → cleanup, with recovery after interruption."""

    state: LifecycleState
    inventory: tuple[InventoryEntry, ...] = ()
    baseline: Baseline | None = None
    resets: tuple[ResetRecord, ...] = ()
    cleanup_failures: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _consistent(self) -> EnvironmentLifecycle:
        s = self.state
        if s in (LifecycleState.BASELINE_RECORDED, LifecycleState.IN_USE, LifecycleState.RESETTING) and (
            self.baseline is None
        ):
            raise ValueError("a baseline snapshot is required before the environment is used (ENV-02)")
        if self.baseline is not None:
            for r in self.resets:
                if r.at < self.baseline.recorded_at:
                    raise ValueError("reset recorded before the baseline")
            if s is LifecycleState.IN_USE and any(
                r.verified_fingerprint_sha256 != self.baseline.fingerprint_sha256 for r in self.resets
            ):
                raise ValueError("an unverified reset (fingerprint differs from baseline) blocks use (ENV-03)")
        if s is LifecycleState.CLEANED:
            if self.cleanup_failures:
                raise ValueError("cleanup failures require state cleanup_failed")
            for e in self.inventory:
                if e.created_at is not None and (e.destroyed_at is None or not e.verified_absent):
                    raise ValueError(
                        f"cleaned requires every created resource destroyed and verified ({e.resource_id})"
                    )
        if s is LifecycleState.CLEANUP_FAILED and not self.cleanup_failures:
            raise ValueError("cleanup_failed must list the exact resource ids that remain (ENV-05)")
        return self


class RuntimeEnvironment(StrictModel):
    id: EntityId
    target_identity_id: EntityId
    environment_class: EnvironmentClass
    isolation_level: IsolationLevel | None = None
    disposable: bool
    digest_pinned: bool
    configuration_fingerprint: Sha256Hex
    network_policy_id: Name | None = None
    data_set_kind: DataSetKind
    data_set_id: Name | None = None
    integrations: dict[Name, IntegrationMode] = Field(default_factory=dict)
    credentials_kind: CredentialsKind
    lifecycle: EnvironmentLifecycle | None = None
    created_at: AwareDatetime | None = None
    destroyed_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _rules(self) -> RuntimeEnvironment:
        env = self.environment_class
        if env is EnvironmentClass.MACOS_NATIVE and self.isolation_level is None:
            raise ValueError("macOS environments must record an isolation level (TGT-06)")
        if env is not EnvironmentClass.MACOS_NATIVE and self.isolation_level is not None:
            raise ValueError("isolation levels apply only to macOS environments")
        if env is EnvironmentClass.ISOLATED_REPLICA:
            if self.data_set_kind is not DataSetKind.SYNTHETIC:
                raise ValueError("isolated replicas use synthetic data only (TGT-05)")
            if self.credentials_kind is CredentialsKind.SHARED:
                raise ValueError("isolated replicas use disposable credentials only (TGT-05)")
            if any(m is IntegrationMode.LIVE for m in self.integrations.values()):
                raise ValueError("isolated replicas must not reach live external integrations (TGT-05)")
            if not self.digest_pinned:
                raise ValueError("isolated replicas run digest-pinned images (TGT-05)")
            if self.network_policy_id is None:
                raise ValueError("isolated replicas require a recorded network policy")
        if self.disposable and self.lifecycle is None:
            raise ValueError("disposable environments record their lifecycle and cleanup inventory (ENV-01…05)")
        if env is EnvironmentClass.PRODUCTION and self.disposable:
            raise ValueError("a production environment is never disposable")
        return self


# --------------------------------------------------------------- differences and comparison


class DifferenceDimension(StrEnum):
    CODE_VERSION = "code_version"
    ARTIFACT_DIGEST = "artifact_digest"
    CONFIGURATION = "configuration"
    FEATURE_FLAGS = "feature_flags"
    DATA = "data"
    EXTERNAL_INTEGRATIONS = "external_integrations"
    CREDENTIALS = "credentials"
    NETWORK_EXPOSURE = "network_exposure"
    SCALE_RESOURCES = "scale_resources"
    PLATFORM_VIRTUALIZATION = "platform_virtualization"
    TIME_DEPENDENT_STATE = "time_dependent_state"


class DifferenceImpact(StrEnum):
    NONE = "none"
    MAY_AFFECT_FINDINGS = "may_affect_findings"
    INVALIDATES_CLASS = "invalidates_class"


SummaryText = Annotated[str, Field(max_length=300)]


class EnvironmentDifference(StrictModel):
    id: EntityId
    environment_id: EntityId
    dimension: DifferenceDimension
    reference_summary: SummaryText
    assessed_summary: SummaryText
    differing_keys: tuple[Name, ...] = ()  # configuration keys by name only, never values
    impact: DifferenceImpact
    affected_finding_classes: tuple[Name, ...] = ()

    @model_validator(mode="after")
    def _classes(self) -> EnvironmentDifference:
        if self.impact is not DifferenceImpact.NONE and not self.affected_finding_classes:
            raise ValueError("a difference that may affect findings must name the affected finding classes")
        return self


class ComparisonStatus(StrEnum):
    EQUAL = "equal"
    DIFFERENT = "different"
    UNKNOWN = "unknown"


class DimensionComparison(StrictModel):
    dimension: DifferenceDimension
    reference_value_sha256: Sha256Hex | None
    reference_source: ValueSource
    assessed_value_sha256: Sha256Hex | None
    status: ComparisonStatus
    impact: DifferenceImpact
    affected_finding_classes: tuple[Name, ...] = ()
    limitation: str = Field(default="", max_length=500)

    @model_validator(mode="after")
    def _status(self) -> DimensionComparison:
        if self.reference_source is ValueSource.UNKNOWN or self.reference_value_sha256 is None:
            if self.status is not ComparisonStatus.UNKNOWN:
                raise ValueError("a dimension without a known reference value must have status 'unknown'")
        elif self.assessed_value_sha256 is not None:
            expected = (
                ComparisonStatus.EQUAL
                if self.reference_value_sha256 == self.assessed_value_sha256
                else ComparisonStatus.DIFFERENT
            )
            if self.status is not expected:
                raise ValueError(f"status must be '{expected.value}' for the recorded hashes")
        if self.status is not ComparisonStatus.EQUAL and not self.limitation:
            raise ValueError("unknown or differing dimensions must state the limitation for reports (TGT-10)")
        if self.status is ComparisonStatus.EQUAL and self.impact is not DifferenceImpact.NONE:
            raise ValueError("equal dimensions have impact 'none'")
        return self


class ProductionApplicability(StrEnum):
    APPLIES_AS_TESTED = "applies_as_tested"
    LIKELY_APPLIES = "likely_applies"
    UNCERTAIN = "uncertain"
    NOT_APPLICABLE_TO_PRODUCTION = "not_applicable_to_production"


class ReplicaProductionComparison(StrictModel):
    """TGT-10: explicit, complete comparison of a stand-in environment against production."""

    id: EntityId
    environment_id: EntityId
    reference_target_identity_id: EntityId
    compared_at: AwareDatetime
    dimensions: tuple[DimensionComparison, ...]

    @model_validator(mode="after")
    def _complete(self) -> ReplicaProductionComparison:
        present = [d.dimension for d in self.dimensions]
        if len(set(present)) != len(present):
            raise ValueError("each dimension is compared once")
        missing = set(DifferenceDimension) - set(present)
        if missing:
            raise ValueError(
                "comparison must cover every dimension explicitly (use status 'unknown'): "
                + ", ".join(sorted(m.value for m in missing))
            )
        return self

    def limitations(self) -> tuple[str, ...]:
        return tuple(
            f"{d.dimension.value}: {d.limitation}" for d in self.dimensions if d.status is not ComparisonStatus.EQUAL
        )

    def applicability(self, finding_class: str, *, tested_on_production: bool = False) -> ProductionApplicability:
        """Production applicability of a finding class tested in this environment (EVD-09)."""
        if tested_on_production:
            return ProductionApplicability.APPLIES_AS_TESTED
        relevant = [
            d
            for d in self.dimensions
            if d.status is not ComparisonStatus.EQUAL
            and (finding_class in d.affected_finding_classes or d.status is ComparisonStatus.UNKNOWN)
        ]
        if any(
            d.impact is DifferenceImpact.INVALIDATES_CLASS and finding_class in d.affected_finding_classes
            for d in relevant
        ):
            return ProductionApplicability.NOT_APPLICABLE_TO_PRODUCTION
        if any(d.impact is not DifferenceImpact.NONE or d.status is ComparisonStatus.UNKNOWN for d in relevant):
            return ProductionApplicability.UNCERTAIN
        identical_code = all(
            d.status is ComparisonStatus.EQUAL
            for d in self.dimensions
            if d.dimension in (DifferenceDimension.CODE_VERSION, DifferenceDimension.ARTIFACT_DIGEST)
        )
        return (
            ProductionApplicability.APPLIES_AS_TESTED
            if identical_code and not relevant
            else (ProductionApplicability.LIKELY_APPLIES)
        )


# -------------------------------------------------------------------------------- correlation


class CorrelationBasis(StrEnum):
    PROVENANCE_VERIFIED = "provenance_verified"
    DIGEST_EQUAL = "digest_equal"
    VERSION_MATCH = "version_match"
    DECLARED = "declared"


BASIS_STRENGTH: dict[CorrelationBasis, str] = {
    CorrelationBasis.PROVENANCE_VERIFIED: "strong",
    CorrelationBasis.DIGEST_EQUAL: "strong",
    CorrelationBasis.VERSION_MATCH: "medium",
    CorrelationBasis.DECLARED: "weak",
}


class CorrelationLink(StrictModel):
    target_identity_id: EntityId
    evidence_ids: tuple[EntityId, ...] = Field(min_length=1)


class Correlation(StrictModel):
    """TGT-03/08: evidence for one finding linked across targets on an explicit basis."""

    id: EntityId
    finding_id: str = Field(pattern=r"^SAFE-[A-Z2-7]{16}$")
    links: tuple[CorrelationLink, ...] = Field(min_length=2)
    basis: CorrelationBasis
    confidence: str = Field(pattern=r"^(HIGH|MEDIUM|LOW)$")
    assumption: str = Field(default="", max_length=500)
    created_at: AwareDatetime

    @property
    def strength(self) -> str:
        return BASIS_STRENGTH[self.basis]

    @model_validator(mode="after")
    def _rules(self) -> Correlation:
        ids = [link.target_identity_id for link in self.links]
        if len(set(ids)) < 2:
            raise ValueError("a correlation links evidence from at least two distinct targets")
        if self.basis is CorrelationBasis.DECLARED and not self.assumption:
            raise ValueError("a declared (weak) correlation must record the operator's assumption")
        if self.basis is CorrelationBasis.DECLARED and self.confidence == "HIGH":
            raise ValueError("a weak (declared) correlation cannot have HIGH confidence")
        return self
