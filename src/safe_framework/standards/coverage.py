"""Applicability engine and coverage matrix (standards-strategy §3–§4; STD-02/03, EVD-06).

Rules that cannot be configured away:

* a requirement with no verification result is NOT TESTED — absence of findings never yields PASS;
* PASS needs positive evidence; any FAIL wins over PASS; PASS mixed with partial is PARTIALLY VERIFIED;
* NOT APPLICABLE needs a recorded justification (owner or profile);
* simulated results never contribute assurance.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from pydantic import Field, model_validator

from safe_framework.schemas.common import StrictModel
from safe_framework.standards.models import (
    CatalogItem,
    CoverageMatrix,
    CoverageRow,
    CoverageState,
    Exclusion,
    NormalizedCatalog,
    RequirementResult,
    ResultOutcome,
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

    @model_validator(mode="after")
    def _justified(self) -> ApplicabilitySelection:
        if self.additional_ids and len(self.additional_justification) < 10:
            raise ValueError("requirements added above the selected level need a justification")
        if self.exclude_ids and len(self.exclusion_justification) < 10:
            raise ValueError("profile exclusions need a justification")
        return self


class ApplicabilityProfile(StrictModel):
    profile_id: str = Field(pattern=r"^[a-z][a-z0-9-]{1,48}$")
    version: str = Field(min_length=1, max_length=32)
    selections: tuple[ApplicabilitySelection, ...] = Field(min_length=1)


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
    leaves = [i for i in catalog.items if i.text]  # requirement-bearing items only (not chapters)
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


def _combine(results: list[RequirementResult]) -> tuple[CoverageState, str]:
    real = [r for r in results if not r.simulated]
    if any(r.outcome is ResultOutcome.FAIL for r in results):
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
    not_tested_reason: str = "not verified in this assessment",
) -> CoverageMatrix:
    by_req: dict[str, list[RequirementResult]] = defaultdict(list)
    for r in results:
        if r.catalog_id != catalog.catalog_id:
            continue
        by_req[r.requirement_id].append(r)
    rows: list[CoverageRow] = []
    na = list(not_applicable)
    na_ids = {e.requirement_id for e in na}
    for item in applicable:
        if item.id in na_ids:
            continue
        res = by_req.pop(item.id, [])
        state, reason = _combine(res) if res else (CoverageState.NOT_TESTED, not_tested_reason)
        rows.append(
            CoverageRow(
                catalog_id=catalog.catalog_id,
                catalog_version=catalog.version,
                requirement_id=item.id,
                state=state,
                reason=reason,
                evidence_ids=tuple(e for r in res for e in r.evidence_ids),
                finding_ids=tuple(f for r in res for f in r.finding_ids),
                gaps=tuple(g for r in res for g in r.gaps),
            )
        )
    for e in na:
        rows.append(
            CoverageRow(
                catalog_id=catalog.catalog_id,
                catalog_version=catalog.version,
                requirement_id=e.requirement_id,
                state=CoverageState.NOT_APPLICABLE,
                reason=f"{e.decided_by}: {e.justification}",
            )
        )
    if by_req:
        raise ValueError(f"results for requirements outside the applicable set: {sorted(by_req)[:5]}")
    return CoverageMatrix(assessment_id=assessment_id, rows=tuple(rows), synthetic_catalogs=catalog.synthetic)
