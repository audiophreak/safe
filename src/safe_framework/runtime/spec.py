"""Runtime specification (owner-provided) and replica-to-production comparison (TGT-05/10, AC-M5-22).

The runtime specification describes how SAFE builds and runs an isolated replica of a target
release. It is supplied by the owner as a file, **never read from the target**, because the target
must not choose its own limits, data or destinations. Build contexts and Dockerfiles do come from
the verified snapshot. They are untrusted: they are validated before an offline build inside
Docker and never executed on the host.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, Field, StringConstraints, field_validator, model_validator

from safe_framework.fsutil import validate_relpath
from safe_framework.schemas.common import Name, StrictModel, ValueSource, sha256_of
from safe_framework.schemas.targets import (
    ComparisonStatus,
    DifferenceDimension,
    DifferenceImpact,
    DimensionComparison,
    ReplicaProductionComparison,
)

PathStr = Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9._/-]+$")]
UrlPath = Annotated[str, StringConstraints(min_length=1, max_length=300, pattern=r"^/[\x21-\x7e]*$")]


#: An exact path or a prefix ending in "/*" (e.g. "/manage/*"); no query, no traversal.
def _no_traversal(v: str) -> str:
    if any(seg in ("..", ".") for seg in v.split("/")):
        raise ValueError("path traversal segments are refused")
    return v


ProtectedPath = Annotated[
    str,
    StringConstraints(min_length=1, max_length=300, pattern=r"^/(?:[A-Za-z0-9._~%-][A-Za-z0-9._~/%-]*)?(?:/\*)?$"),
    AfterValidator(_no_traversal),
]


#: An operator declaration that a query parameter of an exact path carries a URL ("PATH?NAME", e.g.
#: "/fetch-doc?loc"). Interface metadata, like an OpenAPI ``format: uri``; it says nothing about whether the
#: endpoint is vulnerable.
UrlParameter = Annotated[
    str,
    StringConstraints(
        min_length=3, max_length=300, pattern=r"^/(?:[A-Za-z0-9._~%-][A-Za-z0-9._~/%-]*)?\?[A-Za-z0-9_.-]{1,64}$"
    ),
    AfterValidator(lambda v: _no_traversal(v.split("?", 1)[0]) and v),
]


def matches_protected(path: str, declared: tuple[str, ...]) -> bool:
    """True when an operator declared ``path`` as requiring authentication (exact path or "/prefix/*")."""
    for d in declared:
        if d.endswith("/*"):
            if path.startswith(d[:-1]) and len(path) > len(d) - 1:
                return True
        elif path == d:
            return True
    return False


class ServiceSpec(StrictModel):
    name: Name
    context: PathStr = "."
    dockerfile: PathStr = "Dockerfile"
    port: int = Field(default=8080, ge=1024, le=65535)
    alias: Name

    @field_validator("context", "dockerfile")
    @classmethod
    def _rel(cls, v: str) -> str:
        if v != ".":
            validate_relpath(v)
        return v


class RuntimeLimits(StrictModel):
    memory_mb: int = Field(default=128, ge=32, le=1024)
    cpus: float = Field(default=0.5, gt=0, le=2)
    pids: int = Field(default=64, ge=16, le=512)
    tmpfs_mb: int = Field(default=16, ge=1, le=256)


class ProductionReference(StrictModel):
    """What is known about the deployed release the replica stands in for (values are hashed, not stored)."""

    source: ValueSource
    commit: str | None = Field(default=None, max_length=64)
    image_digest: str | None = Field(default=None, max_length=80)
    platform: str | None = Field(default=None, max_length=40)
    configuration_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    feature_flags_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    integrations: dict[Name, Literal["live", "mocked", "disabled"]] = Field(default_factory=dict)
    network_exposure: str | None = Field(default=None, max_length=80)
    scale: str | None = Field(default=None, max_length=80)


HostName = Annotated[
    str,
    StringConstraints(
        min_length=1,
        max_length=200,
        pattern=r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$",
    ),
]


class TlsSpec(StrictModel):
    """HTTPS for the replica (M6, AC-M5-02). Trust is explicit and per environment; never global.

    * ``safe_test_ca``: SAFE creates a disposable CA and a leaf for ``server_name`` per environment.
      The target receives the leaf and key through the ``{tls_cert}``/``{tls_key}`` placeholders.
      SAFE trusts only that CA for this environment and pins the leaf.
    * ``owner_ca``: the target image brings its own certificate; the owner supplies the CA
      certificate (PEM) that SAFE must trust for this environment only. The first observed leaf is
      pinned for the life of the environment.
    """

    mode: Literal["safe_test_ca", "owner_ca"] = "safe_test_ca"
    server_name: HostName
    ca_pem: str | None = Field(default=None, max_length=16_384)

    @field_validator("ca_pem")
    @classmethod
    def _pem(cls, v: str | None) -> str | None:
        if v is not None and "-----BEGIN CERTIFICATE-----" not in v:
            raise ValueError("ca_pem must be a PEM certificate")
        return v

    @model_validator(mode="after")
    def _mode(self) -> TlsSpec:
        if (self.mode == "owner_ca") != (self.ca_pem is not None):
            raise ValueError("ca_pem is required for owner_ca and not allowed for safe_test_ca")
        return self


class RuntimeToolSpec(StrictModel):
    """Owner-selected runtime tools for an isolated replica (M6). Policy still decides every action."""

    browser: bool = False
    zap: Literal["off", "baseline", "active"] = "off"
    zap_max_minutes: int = Field(default=2, ge=1, le=10)


class RuntimeSpec(StrictModel):
    schema_version: Literal[1] = 1
    name: Name
    target_service: ServiceSpec
    #: Synthetic service substitutions (mocked integrations) reachable on the internal network only.
    substitutes: tuple[ServiceSpec, ...] = ()
    #: Disposable synthetic identities; SAFE generates a fresh credential for each per environment.
    identities: tuple[Name, ...] = ("alice", "bob")
    #: Environment for the target; values may use {token:NAME}, {canary} and {build} placeholders only.
    env: dict[
        Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{0,63}$")],
        Annotated[str, StringConstraints(max_length=200)],
    ] = Field(default_factory=dict)
    health_path: UrlPath = "/health"
    endpoints: tuple[UrlPath, ...] = Field(default=("/",), min_length=1, max_length=200)
    #: Autonomous discovery (M8): read the endpoints the application itself describes, from same-origin links and
    #: OpenAPI documents at well-known paths. Discovered endpoints are tagged as such, never as operator input.
    discovery: bool = True
    #: Operator declarations (M8), recorded as declaration-assisted input. A security requirement ("these routes
    #: require authentication", as an exact path or a prefix ending in "/*"), never a statement of what is vulnerable.
    protected_endpoints: tuple[ProtectedPath, ...] = Field(default=(), max_length=100)
    #: Operator-supplied locations of interface documents (OpenAPI) on the target, read like the well-known ones.
    interface_documents: tuple[UrlPath, ...] = Field(default=(), max_length=10)
    #: Operator-declared URL-valued query parameters ("PATH?NAME"), for interfaces no document describes.
    url_parameters: tuple[UrlParameter, ...] = Field(default=(), max_length=100)
    limits: RuntimeLimits = Field(default_factory=RuntimeLimits)
    request_timeout_seconds: float = Field(default=10.0, gt=0, le=60)
    max_requests_per_second: float = Field(default=5.0, gt=0, le=20)
    max_identity_staleness_seconds: int = Field(default=60, ge=1, le=3600)
    synthetic_data_set: Name = "synthetic-default"
    production_reference: ProductionReference | None = None
    #: HTTPS replica (M6). Absent = plain HTTP on the internal network.
    tls: TlsSpec | None = None
    #: Browser and ZAP (isolated replicas only); ``zap: active`` still needs P3 and DAST_ACTIVE.
    tools: RuntimeToolSpec = Field(default_factory=RuntimeToolSpec)

    @field_validator("env")
    @classmethod
    def _placeholders(cls, v: dict[str, str]) -> dict[str, str]:
        import re

        for val in v.values():
            for ph in re.findall(r"\{([^}]*)\}", val):
                if not (
                    ph in ("canary", "build", "tls_cert", "tls_key") or re.fullmatch(r"token:[A-Za-z0-9._-]{1,64}", ph)
                ):
                    raise ValueError(f"unsupported placeholder {{{ph}}}")
        return v

    @model_validator(mode="after")
    def _tls_placeholders(self) -> RuntimeSpec:
        uses_tls = any(("{tls_cert}" in x or "{tls_key}" in x) for x in self.env.values())
        if uses_tls and (self.tls is None or self.tls.mode != "safe_test_ca"):
            raise ValueError("{tls_cert}/{tls_key} need tls.mode safe_test_ca")
        return self

    @property
    def scheme(self) -> str:
        return "https" if self.tls else "http"

    @property
    def url_host(self) -> str:
        """Host of the logical URL: the certificate's server name for HTTPS, the internal alias otherwise."""
        return self.tls.server_name if self.tls else self.target_service.alias

    @property
    def logical_origin(self) -> str:
        """Stable destination identity (bound into approvals); independent of SAFE's ephemeral relay port."""
        return f"{self.scheme}://{self.url_host}:{self.target_service.port}"

    @property
    def sha256(self) -> str:
        return sha256_of(self.model_dump(mode="json"))


def _h(v: object | None) -> str | None:
    return None if v is None else hashlib.sha256(str(v).encode()).hexdigest()


def compare_with_production(
    env_id: str,
    spec: RuntimeSpec,
    *,
    reference_target_id: str,
    snapshot_commit: str,
    image_digest: str,
    platform: str,
    config_fingerprint: str,
) -> ReplicaProductionComparison:
    """Every dimension explicitly: equal, different (with limitation) or unknown (AC-M5-22)."""
    ref = spec.production_reference
    src = ref.source if ref is not None else ValueSource.UNKNOWN

    def dim(
        d: DifferenceDimension,
        refv: object | None,
        assessed: object | None,
        *,
        limitation: str,
        impact: DifferenceImpact = DifferenceImpact.MAY_AFFECT_FINDINGS,
        classes: tuple[str, ...] = ("all",),
    ) -> DimensionComparison:
        rh, ah = _h(refv), _h(assessed)
        if ref is None or rh is None:
            return DimensionComparison(
                dimension=d,
                reference_value_sha256=None,
                reference_source=ValueSource.UNKNOWN,
                assessed_value_sha256=ah,
                status=ComparisonStatus.UNKNOWN,
                impact=impact,
                affected_finding_classes=classes,
                limitation=limitation or "no production reference value",
            )
        status = ComparisonStatus.EQUAL if rh == ah else ComparisonStatus.DIFFERENT
        return DimensionComparison(
            dimension=d,
            reference_value_sha256=rh,
            reference_source=src,
            assessed_value_sha256=ah,
            status=status,
            impact=DifferenceImpact.NONE if status is ComparisonStatus.EQUAL else impact,
            affected_finding_classes=() if status is ComparisonStatus.EQUAL else classes,
            limitation="" if status is ComparisonStatus.EQUAL else limitation,
        )

    integ = {s.name: "mocked" for s in spec.substitutes}
    D = DifferenceDimension
    dims = (
        dim(
            D.CODE_VERSION,
            ref.commit if ref else None,
            snapshot_commit,
            limitation="replica built from a different commit than production",
        ),
        dim(
            D.ARTIFACT_DIGEST,
            ref.image_digest if ref else None,
            image_digest,
            limitation="replica image rebuilt offline from source; its digest differs from the deployed artifact",
        ),
        dim(
            D.CONFIGURATION,
            ref.configuration_sha256 if ref else None,
            config_fingerprint,
            limitation="runtime configuration differs (synthetic values, limits)",
        ),
        dim(
            D.FEATURE_FLAGS,
            ref.feature_flags_sha256 if ref else None,
            None,
            limitation="feature flags of production are not known to SAFE",
        ),
        dim(
            D.DATA,
            "production" if ref else None,
            f"synthetic:{spec.synthetic_data_set}",
            limitation="synthetic data only; data-dependent behaviour may differ",
            classes=("insecure_direct_object_reference", "information_disclosure"),
        ),
        dim(
            D.EXTERNAL_INTEGRATIONS,
            sorted((ref.integrations if ref else {}).items()) if ref else None,
            sorted(integ.items()),
            limitation="integrations replaced by synthetic substitutes",
            classes=("server_side_request_forgery",),
        ),
        dim(
            D.CREDENTIALS,
            "production" if ref else None,
            "disposable",
            limitation="disposable synthetic credentials",
            classes=("missing_authentication",),
        ),
        dim(
            D.NETWORK_EXPOSURE,
            ref.network_exposure if ref else None,
            "internal-network-only+docker-exec-relay",
            limitation="replica reachable only through SAFE's in-process loopback relay (docker exec); "
            "no egress, no published port",
        ),
        dim(
            D.SCALE_RESOURCES,
            ref.scale if ref else None,
            f"{spec.limits.memory_mb}MiB/{spec.limits.cpus}cpu/{spec.limits.pids}pids",
            limitation="single small container; load-dependent behaviour not reproduced",
            impact=DifferenceImpact.MAY_AFFECT_FINDINGS,
            classes=("denial_of_service",),
        ),
        dim(
            D.PLATFORM_VIRTUALIZATION,
            ref.platform if ref else None,
            platform,
            limitation="replica runs in Docker Desktop's Linux VM on Apple silicon",
        ),
        dim(D.TIME_DEPENDENT_STATE, None, None, limitation="time-dependent production state is not reproduced"),
    )
    return ReplicaProductionComparison(
        id=f"cmp_{env_id[4:]}",
        environment_id=env_id,
        reference_target_identity_id=reference_target_id,
        compared_at=datetime.now(UTC),
        dimensions=dims,
    )
