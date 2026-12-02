"""Standards catalog data model (standards-strategy §3–§4; STD-01…04).

Requirement text comes only from official artifacts imported with provenance; SAFE never authors
or paraphrases requirement text. Synthetic catalogs exist for tests and the self-test only, are
flagged ``synthetic`` everywhere and can never be pinned to a real assessment by accident.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from safe_framework.schemas.common import AwareDatetime, Sha256Hex, StrictModel, sha256_of

CATALOG_ID_RE = r"^[a-z][a-z0-9-]{1,48}$"
VERSION_RE = r"^[0-9A-Za-z][0-9A-Za-z._-]{0,31}$"
ITEM_ID_RE = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$"


class CatalogStatus(StrEnum):
    FINAL = "final"
    DRAFT = "draft"


class CatalogAuthority(StrEnum):
    """Who wrote the catalog content. Only ``official`` catalogs are standards; the others are labelled."""

    OFFICIAL = "official"  # published by the standards body; SAFE never edits its text
    SAFE_AUTHORED = "safe-authored"  # SAFE's own baselines (e.g. native macOS); never presented as official
    SYNTHETIC = "synthetic"  # tests and self-test only


class CatalogKind(StrEnum):
    REQUIREMENTS = "requirements"  # ASVS, MASVS
    WEAKNESSES = "weaknesses"  # CWE
    CATEGORIES = "categories"  # Top 10 lists, CWE Top 25
    TEST_IDS = "test_ids"  # WSTG
    CONTROLS = "controls"  # SAFE-authored control baselines
    SCORING_TABLES = "scoring_tables"  # CVSS 4.0 reference tables


class ArtifactComponent(StrictModel):
    """One file of a multi-file official artifact (e.g. the three CVSS v4.0 table sources)."""

    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
    source_url: str = Field(pattern=r"^https://[^\s]+$")
    expected_sha256: Sha256Hex | None


def composite_sha256(components: list[tuple[str, str]]) -> str:
    """Hash of a multi-file artifact: SHA-256 over the canonical [[name, sha256], …] list."""
    return sha256_of([[n, h] for n, h in components])


class CatalogDescriptor(StrictModel):
    """Committed, reviewed description of an official artifact (``standards/descriptors``)."""

    catalog_id: str = Field(pattern=CATALOG_ID_RE)
    title: str = Field(min_length=3, max_length=200)
    version: str = Field(pattern=VERSION_RE)
    status: CatalogStatus
    kind: CatalogKind
    source_url: str = Field(pattern=r"^https://[^\s]+$")
    homepage: str = Field(pattern=r"^https://[^\s]+$")
    #: SHA-256 of the official artifact. ``None`` = not yet pinned: import is refused until a
    #: reviewed change records the hash of the verified official artifact.
    expected_sha256: Sha256Hex | None
    #: Immutable upstream revision the URL is bound to (e.g. ``OWASP/ASVS@<commit>``), when the
    #: publisher offers one. ``None`` = mutable publisher URL; the content's own version is verified.
    source_revision: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._/-]{1,80}@[0-9a-f]{40}$")
    authority: CatalogAuthority = CatalogAuthority.OFFICIAL
    artifact_format: Literal["csv", "json", "xml", "xml-zip", "js-bundle", "markdown-bundle", "yaml"]
    licence: str = Field(min_length=2, max_length=80)  # SPDX id or named terms
    attribution: str = Field(min_length=10, max_length=1000)
    redistribution: Literal["permitted_with_attribution", "share_alike", "not_permitted"]
    vendored: bool = False
    parser: str = Field(pattern=r"^[a-z0-9_]{2,40}$")
    expected_item_count: int | None = Field(default=None, ge=1)
    synthetic: bool = False
    components: tuple[ArtifactComponent, ...] = ()
    parser_options: dict[str, str] = Field(default_factory=dict)
    notes: str = Field(default="", max_length=1000)

    @model_validator(mode="before")
    @classmethod
    def _default_authority(cls, data: Any) -> Any:
        if isinstance(data, dict) and "authority" not in data and data.get("synthetic"):
            return {**data, "authority": CatalogAuthority.SYNTHETIC.value}
        return data

    @model_validator(mode="after")
    def _licence(self) -> CatalogDescriptor:
        if self.components:
            names = [c.name for c in self.components]
            if len(names) != len(set(names)):
                raise ValueError("duplicate component names")
            hashes = [c.expected_sha256 for c in self.components]
            if all(h is not None for h in hashes):
                expected = composite_sha256([(c.name, c.expected_sha256 or "") for c in self.components])
                if self.expected_sha256 != expected:
                    raise ValueError("expected_sha256 of a multi-file artifact must be the composite of its components")
            elif self.expected_sha256 is not None:
                raise ValueError("a multi-file artifact is pinned only when every component is pinned")
        if self.vendored and self.redistribution == "not_permitted":
            raise ValueError("a catalog whose licence does not permit redistribution can never be vendored")
        if self.synthetic and not self.catalog_id.startswith("synthetic-"):
            raise ValueError("synthetic catalogs use the 'synthetic-' id prefix")
        if self.synthetic != (self.authority is CatalogAuthority.SYNTHETIC):
            raise ValueError("synthetic catalogs (and only they) have authority 'synthetic'")
        if self.authority is CatalogAuthority.SAFE_AUTHORED and not self.catalog_id.startswith("safe-"):
            raise ValueError("SAFE-authored catalogs use the 'safe-' id prefix")
        if self.authority is CatalogAuthority.OFFICIAL and self.catalog_id.startswith("safe-"):
            raise ValueError("the 'safe-' prefix is reserved for SAFE-authored catalogs")
        if not self.synthetic and self.catalog_id.startswith("synthetic-"):
            raise ValueError("the 'synthetic-' prefix is reserved for synthetic catalogs")
        return self

    @property
    def pinned(self) -> bool:
        return self.expected_sha256 is not None


class CatalogItem(StrictModel):
    id: str = Field(pattern=ITEM_ID_RE)
    title: str = Field(default="", max_length=500)
    text: str = Field(default="", max_length=20_000)
    section_path: tuple[str, ...] = ()
    levels: tuple[int, ...] = ()
    tags: tuple[str, ...] = ()
    parent_id: str | None = None
    status: str = Field(default="", max_length=40)
    refs: dict[str, tuple[str, ...]] = Field(default_factory=dict)

    @field_validator("levels")
    @classmethod
    def _levels(cls, v: tuple[int, ...]) -> tuple[int, ...]:
        if any(lv not in (1, 2, 3) for lv in v):
            raise ValueError("levels are 1, 2 or 3")
        return tuple(sorted(set(v)))


class NormalizedCatalog(StrictModel):
    catalog_id: str = Field(pattern=CATALOG_ID_RE)
    version: str = Field(pattern=VERSION_RE)
    status: CatalogStatus
    kind: CatalogKind
    title: str
    licence: str
    attribution: str
    source_url: str
    original_sha256: Sha256Hex
    parser: str
    parser_version: str
    synthetic: bool = False
    authority: CatalogAuthority = CatalogAuthority.OFFICIAL
    source_revision: str | None = None
    items: tuple[CatalogItem, ...] = ()
    data: dict[str, Any] = Field(default_factory=dict)  # e.g. CVSS scoring tables

    @model_validator(mode="after")
    def _unique(self) -> NormalizedCatalog:
        ids = [i.id for i in self.items]
        if len(ids) != len(set(ids)):
            dup = sorted({i for i in ids if ids.count(i) > 1})[:5]
            raise ValueError(f"duplicate catalog item ids: {dup}")
        return self

    def sha256(self) -> str:
        return sha256_of(self.model_dump(mode="json"))

    def item(self, item_id: str) -> CatalogItem | None:
        return next((i for i in self.items if i.id == item_id), None)

    def versioned_id(self, item_id: str) -> str:
        return versioned_id(self.catalog_id, self.version, item_id)


def versioned_id(catalog_id: str, version: str, item_id: str) -> str:
    """Exact, version-qualified control identifier, e.g. ``owasp-asvs@5.0.0:1.2.5``.

    A bare requirement id is ambiguous across standard versions (ASVS renumbered between 4.0.3
    and 5.0.0); every export, mapping and coverage row carries this form.
    """
    return f"{catalog_id}@{version}:{item_id}"


class Provenance(StrictModel):
    catalog_id: str
    version: str
    retrieved_at: AwareDatetime
    retrieval: Literal["https", "file", "package"]
    source: str = Field(max_length=2048)  # final URL, "file:<basename>" or "package:<name>" (never a local path)
    source_revision: str | None = None
    http_metadata: dict[str, str] = Field(default_factory=dict)
    original_sha256: Sha256Hex
    original_size: int = Field(ge=0)
    normalized_sha256: Sha256Hex
    parser: str
    parser_version: str
    descriptor_sha256: Sha256Hex


# ----------------------------------------------------------------------------- coverage


class CoverageState(StrEnum):
    PASS = "PASS"  # noqa: S105 - coverage state, not a credential
    FAIL = "FAIL"
    PARTIALLY_VERIFIED = "PARTIALLY VERIFIED"
    NOT_TESTED = "NOT TESTED"
    NOT_APPLICABLE = "NOT APPLICABLE"


class ResultOutcome(StrEnum):
    PASS = "pass"  # noqa: S105 - outcome, not a credential
    FAIL = "fail"
    PARTIAL = "partial"


class RequirementResult(StrictModel):
    """One piece of verification for one requirement. Positive outcomes require evidence.

    ``assessment_id`` binds the result (and the evidence and findings it cites) to one assessment;
    coverage refuses results or evidence from another assessment (cross-assessment containment).
    """

    assessment_id: str = Field(pattern=r"^asm_[A-Za-z0-9]{6,64}$")
    catalog_id: str
    requirement_id: str
    outcome: ResultOutcome
    evidence_ids: tuple[str, ...] = ()
    finding_ids: tuple[str, ...] = ()
    gaps: tuple[str, ...] = ()
    simulated: bool = False
    source: str = Field(min_length=1, max_length=120)

    @model_validator(mode="after")
    def _evidence(self) -> RequirementResult:
        if self.outcome is ResultOutcome.PASS and not self.evidence_ids:
            raise ValueError("PASS requires positive verification evidence (EVD-06)")
        if self.outcome is ResultOutcome.FAIL and not (self.evidence_ids or self.finding_ids):
            raise ValueError("FAIL requires a finding or definitive evidence")
        if self.outcome is ResultOutcome.PARTIAL and not self.gaps:
            raise ValueError("PARTIALLY VERIFIED results list their gaps")
        if self.simulated and self.outcome is not ResultOutcome.FAIL:
            # Simulated work never produces assurance; the engine refuses to record it as such.
            raise ValueError("simulated results can never contribute PASS or partial verification")
        return self


class Exclusion(StrictModel):
    catalog_id: str
    requirement_id: str
    justification: str = Field(min_length=10, max_length=2000)
    decided_by: Literal["owner", "profile"]


class Applicability(StrEnum):
    APPLICABLE = "applicable"
    #: Selected, but whether it applies could not be determined (recorded reason). It stays in the
    #: denominator and can never be NOT APPLICABLE until someone decides.
    UNCERTAIN = "uncertain"
    NOT_APPLICABLE = "not_applicable"


class Uncertainty(StrictModel):
    catalog_id: str
    requirement_id: str
    reason: str = Field(min_length=10, max_length=2000)
    decided_by: Literal["owner", "profile", "engine"]


class CoverageRow(StrictModel):
    catalog_id: str
    catalog_version: str
    requirement_id: str
    versioned_id: str
    applicability: Applicability
    state: CoverageState
    reason: str
    evidence_ids: tuple[str, ...] = ()
    finding_ids: tuple[str, ...] = ()
    gaps: tuple[str, ...] = ()


class CoverageMatrix(StrictModel):
    assessment_id: str
    catalog_id: str
    catalog_version: str
    catalog_normalized_sha256: Sha256Hex
    catalog_original_sha256: Sha256Hex
    catalog_authority: CatalogAuthority
    #: Number of requirement-bearing items in the pinned catalog (the selection's universe).
    catalog_requirement_count: int = Field(ge=0)
    rows: tuple[CoverageRow, ...]
    synthetic_catalogs: bool = False

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in CoverageState}
        for r in self.rows:
            out[r.state.value] += 1
        return out

    def summary(self) -> dict[str, Any]:
        """Deterministic coverage figures with their denominators stated explicitly.

        Denominator for every ratio = applicable + uncertain requirements (NOT APPLICABLE rows are
        excluded and reported separately). Ratios are exact integers plus a percentage string
        rounded half-up to one decimal; no floating-point arithmetic is involved.
        """
        c = self.counts()
        na = c[CoverageState.NOT_APPLICABLE.value]
        denominator = len(self.rows) - na
        uncertain = sum(1 for r in self.rows if r.applicability is Applicability.UNCERTAIN)
        verified = c[CoverageState.PASS.value]
        assessed = verified + c[CoverageState.FAIL.value] + c[CoverageState.PARTIALLY_VERIFIED.value]
        return {
            "catalog": versioned_id(self.catalog_id, self.catalog_version, "*"),
            "catalog_requirement_count": self.catalog_requirement_count,
            "selected": len(self.rows),
            "not_applicable": na,
            "denominator": denominator,
            "denominator_definition": "selected requirements minus NOT APPLICABLE (uncertain ones included)",
            "uncertain": uncertain,
            "counts": c,
            "verified": {"numerator": verified, "denominator": denominator, "percent": _percent(verified, denominator)},
            "assessed": {"numerator": assessed, "denominator": denominator, "percent": _percent(assessed, denominator)},
            "not_tested": {
                "numerator": c[CoverageState.NOT_TESTED.value],
                "denominator": denominator,
                "percent": _percent(c[CoverageState.NOT_TESTED.value], denominator),
            },
        }


def _percent(numerator: int, denominator: int) -> str | None:
    """Exact half-up rounding of numerator/denominator*100 to one decimal (None when 0/0)."""
    if denominator == 0:
        return None
    tenths, rem = divmod(numerator * 1000, denominator)
    if rem * 2 >= denominator:
        tenths += 1
    return f"{tenths // 10}.{tenths % 10}"
