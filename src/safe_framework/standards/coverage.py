"""Applicability engine and coverage matrix (standards-strategy §3–§4; STD-02/03, EVD-06).

Rules that cannot be configured away:

* a requirement with no verification result is NOT TESTED — absence of findings never yields PASS;
* PASS needs positive evidence; any FAIL wins over PASS; PASS mixed with partial is PARTIALLY VERIFIED;
* NOT APPLICABLE needs a recorded justification (owner or profile);
* applicability that cannot be determined is recorded as UNCERTAIN with a reason; uncertain
  requirements stay in the denominator (NOT TESTED until verified) and are never silently dropped;
* simulated results never contribute assurance;
* results, evidence and findings from another assessment are refused (cross-assessment containment);
* rows follow the pinned catalog's order, so the same inputs always give byte-identical exports.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Set

from pydantic import Field, model_validator

from safe_framework.schemas.common import StrictModel
from safe_framework.standards.models import (
    Applicability,
    CatalogItem,
    CoverageMatrix,
    CoverageRow,
    CoverageState,
    Exclusion,
    NormalizedCatalog,
    RequirementResult,
    ResultOutcome,
    Uncertainty,
)


class ApplicabilitySelection(StrictModel):
    """Which requirements of one catalog a profile selects (by level, section, id and tags)."""

    catalog_id: str
    max_level: int | None = Field(default=None, ge=1, le=3)
    include_sections: tuple[str, ...] = ()
    include_ids: tuple[str, ...] = ()
    exclude_ids: tuple[str, ...] = ()
    tags_any: tuple[str, ...] = ()
    #: Requirements above ``max_level`` that the profile adds explicitly (e.g. a justified L3 subset).
    additional_ids: tuple[str, ...] = ()
    additional_justification: str = Field(default="", max_length=2000)
    exclusion_justification: str = Field(default="", max_length=2000)
    #: Selected requirements whose applicability the profile cannot decide in advance.
    uncertain_ids: tuple[str, ...] = ()
    uncertainty_reason: str = Field(default="", max_length=2000)

    @model_validator(mode="after")
    def _justified(self) -> ApplicabilitySelection:
        if self.additional_ids and len(self.additional_justification) < 10:
            raise ValueError("requirements added above the selected level need a justification")
        if self.exclude_ids and len(self.exclusion_justification) < 10:
            raise ValueError("profile exclusions need a justification")
        if self.uncertain_ids and len(self.uncertainty_reason) < 10:
            raise ValueError("uncertain applicability needs a recorded reason")
        return self


class ApplicabilityProfile(StrictModel):
    profile_id: str = Field(pattern=r"^[a-z][a-z0-9-]{1,48}$")
    version: str = Field(min_length=1, max_length=32)
    title: str = Field(default="", max_length=200)
    description: str = Field(default="", max_length=2000)
    selections: tuple[ApplicabilitySelection, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _one_selection_per_catalog(self) -> ApplicabilityProfile:
        ids = [s.catalog_id for s in self.selections]
        if len(ids) != len(set(ids)):
            raise ValueError("a profile has at most one selection per catalog")
        return self

    def selection(self, catalog_id: str) -> ApplicabilitySelection | None:
        return next((s for s in self.selections if s.catalog_id == catalog_id), None)


def _selected(item: CatalogItem, sel: ApplicabilitySelection) -> bool:
    if item.id in sel.additional_ids or item.id in sel.include_ids:
        return True
    has_filters = bool(sel.include_sections or sel.tags_any or sel.max_level is not None)
    if sel.include_ids and not has_filters:
        return False  # an explicit id list without filters selects exactly those ids
    if sel.include_sections and not any(s in sel.include_sections for s in item.section_path):
        return False
    if sel.tags_any and not set(item.tags) & set(sel.tags_any):
        return False
    return sel.max_level is None or (bool(item.levels) and min(item.levels) <= sel.max_level)


def applicable_requirements(
    catalog: NormalizedCatalog,
    selection: ApplicabilitySelection,
    owner_exclusions: Iterable[Exclusion] = (),
) -> tuple[list[CatalogItem], list[Exclusion]]:
    """Return (applicable items, not-applicable exclusions with justification)."""
    if selection.catalog_id != catalog.catalog_id:
        raise ValueError("selection is for a different catalog")
    leaves = requirement_items(catalog)
    named = set(selection.include_ids) | set(selection.additional_ids) | set(selection.exclude_ids)
    named |= set(selection.uncertain_ids)
    unknown_named = named - {i.id for i in leaves}
    if unknown_named:
        raise ValueError(f"selection names requirements absent from {catalog.catalog_id}: {sorted(unknown_named)[:5]}")
    chosen = [i for i in leaves if _selected(i, selection)]
    excluded: list[Exclusion] = [
        Exclusion(
            catalog_id=catalog.catalog_id,
            requirement_id=i.id,
            justification=selection.exclusion_justification,
            decided_by="profile",
        )
        for i in chosen
        if i.id in selection.exclude_ids
    ]
    owner = {e.requirement_id: e for e in owner_exclusions if e.catalog_id == catalog.catalog_id}
    known = {i.id for i in leaves}
    unknown = set(owner) - known
    if unknown:
        raise ValueError(f"exclusions name unknown requirements: {sorted(unknown)[:5]}")
    excluded += [owner[i.id] for i in chosen if i.id in owner and i.id not in selection.exclude_ids]
    out_ids = {e.requirement_id for e in excluded}
    return [i for i in chosen if i.id not in out_ids], excluded


def requirement_items(catalog: NormalizedCatalog) -> list[CatalogItem]:
    """Requirement-bearing items (those with official requirement text), in catalog order."""
    return [i for i in catalog.items if i.text]


def selection_uncertainties(selection: ApplicabilitySelection, applicable: Iterable[CatalogItem]) -> list[Uncertainty]:
    ids = {i.id for i in applicable}
    return [
        Uncertainty(
            catalog_id=selection.catalog_id, requirement_id=r, reason=selection.uncertainty_reason, decided_by="profile"
        )
        for r in selection.uncertain_ids
        if r in ids
    ]


#: Results whose source starts with this prefix come from SAFE's verification-method sets (standards.methods).
_METHOD_PREFIX = "method "


def _combine(results: list[RequirementResult]) -> tuple[CoverageState, str]:
    real = [r for r in results if not r.simulated]
    fails = [r for r in results if r.outcome is ResultOutcome.FAIL]
    if fails:
        if all(r.source.startswith(_METHOD_PREFIX) for r in fails):
            return (
                CoverageState.FAIL,
                "non-conformance indicated by deterministic scanner findings (scanner observations stay unconfirmed "
                "until triaged; a false-positive disposition withdraws them)",
            )
        return CoverageState.FAIL, "confirmed non-conformance"
    if not real:
        return CoverageState.NOT_TESTED, "no verification evidence"
    outcomes = {r.outcome for r in real}
    if outcomes == {ResultOutcome.PASS}:
        return CoverageState.PASS, "positive verification evidence"
    return CoverageState.PARTIALLY_VERIFIED, "some aspects verified; gaps listed"


def coverage_matrix(
    assessment_id: str,
    catalog: NormalizedCatalog,
    applicable: Iterable[CatalogItem],
    not_applicable: Iterable[Exclusion],
    results: Iterable[RequirementResult],
    *,
    uncertain: Iterable[Uncertainty] = (),
    assessment_evidence_ids: Set[str] | None = None,
    assessment_finding_ids: Set[str] | None = None,
    not_tested_reason: str = "not verified in this assessment",
    not_tested_reasons: Mapping[str, str] | None = None,
) -> CoverageMatrix:
    """Coverage of one pinned catalog for one assessment.

    ``assessment_evidence_ids`` / ``assessment_finding_ids`` are the ids recorded for *this*
    assessment; when given, every cited id must be among them (cross-assessment containment).
    """
    by_req: dict[str, list[RequirementResult]] = defaultdict(list)
    for r in results:
        if r.assessment_id != assessment_id:
            raise ValueError(f"result for {r.requirement_id} belongs to another assessment; refused")
        if r.catalog_id != catalog.catalog_id:
            continue
        if assessment_evidence_ids is not None:
            foreign = [e for e in r.evidence_ids if e not in assessment_evidence_ids]
            if foreign:
                raise ValueError(f"evidence {foreign[:3]} is not recorded for {assessment_id}; refused")
        if assessment_finding_ids is not None:
            foreign = [f for f in r.finding_ids if f not in assessment_finding_ids]
            if foreign:
                raise ValueError(f"findings {foreign[:3]} are not recorded for {assessment_id}; refused")
        by_req[r.requirement_id].append(r)
    order = {i.id: n for n, i in enumerate(catalog.items)}
    na = list(not_applicable)
    na_ids = {e.requirement_id for e in na}
    applicable_items = [i for i in applicable if i.id not in na_ids]
    unsure = {u.requirement_id: u for u in uncertain if u.catalog_id == catalog.catalog_id}
    stray = set(unsure) - {i.id for i in applicable_items} - na_ids
    if stray:
        raise ValueError(f"uncertainty recorded for requirements outside the selection: {sorted(stray)[:5]}")
    rows: list[CoverageRow] = []
    for item in applicable_items:
        res = by_req.pop(item.id, [])
        state, reason = (
            _combine(res)
            if res
            else (CoverageState.NOT_TESTED, (not_tested_reasons or {}).get(item.id, not_tested_reason))
        )
        applicability = Applicability.APPLICABLE
        if item.id in unsure:
            applicability = Applicability.UNCERTAIN
            reason = f"{reason}; applicability uncertain ({unsure[item.id].decided_by}): {unsure[item.id].reason}"
        rows.append(
            CoverageRow(
                catalog_id=catalog.catalog_id,
                catalog_version=catalog.version,
                requirement_id=item.id,
                versioned_id=catalog.versioned_id(item.id),
                applicability=applicability,
                state=state,
                reason=reason,
                evidence_ids=tuple(e for r in res for e in r.evidence_ids),
                finding_ids=tuple(f for r in res for f in r.finding_ids),
                gaps=tuple(g for r in res for g in r.gaps),
            )
        )
    for e in na:
        if by_req.pop(e.requirement_id, None):
            raise ValueError(f"{e.requirement_id} is NOT APPLICABLE but has verification results")
        rows.append(
            CoverageRow(
                catalog_id=catalog.catalog_id,
                catalog_version=catalog.version,
                requirement_id=e.requirement_id,
                versioned_id=catalog.versioned_id(e.requirement_id),
                applicability=Applicability.NOT_APPLICABLE,
                state=CoverageState.NOT_APPLICABLE,
                reason=f"{e.decided_by}: {e.justification}",
            )
        )
    if by_req:
        raise ValueError(f"results for requirements outside the applicable set: {sorted(by_req)[:5]}")
    rows.sort(key=lambda r: order.get(r.requirement_id, len(order)))
    return CoverageMatrix(
        assessment_id=assessment_id,
        catalog_id=catalog.catalog_id,
        catalog_version=catalog.version,
        catalog_normalized_sha256=catalog.sha256(),
        catalog_original_sha256=catalog.original_sha256,
        catalog_authority=catalog.authority,
        catalog_requirement_count=len(requirement_items(catalog)),
        rows=tuple(rows),
        synthetic_catalogs=catalog.synthetic,
    )
