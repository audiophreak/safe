"""Coverage of an assessment against its pinned catalogs (shared by the CLI and the local API).

Everything comes from the assessment's own immutable records: the pinned catalog versions
(verified against their pinned hashes), the bound applicability profile (stored whole), owner
NOT APPLICABLE and uncertainty decisions, and the assessment's own evidence ids. The binding block
names the target snapshot and authorization manifest the coverage belongs to.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Any

from safe_framework.errors import NotFound, ValidationFailed
from safe_framework.standards.coverage import (
    ApplicabilitySelection,
    applicable_requirements,
    coverage_matrix,
    selection_uncertainties,
)
from safe_framework.standards.models import CoverageMatrix, Exclusion, RequirementResult, Uncertainty
from safe_framework.standards.profiles import bound_profile, profile_sha256
from safe_framework.standards.store import CatalogStore, load_pinned, pinned_catalogs
from safe_framework.version import MILESTONE, __version__

#: M2 has no verification sources (scanners M3, AI review M4, dynamic testing M5).
NO_VERIFICATION_REASON = "no verification capability in this build"


@dataclass(frozen=True)
class AssessmentCoverage:
    matrix: CoverageMatrix
    binding: dict[str, Any]


def assessment_coverage(
    store: CatalogStore,
    conn: sqlite3.Connection,
    assessment_id: str,
    catalog_id: str,
    *,
    max_level: int | None = None,
    results: list[RequirementResult] | None = None,
) -> AssessmentCoverage:
    row = conn.execute(
        "SELECT id, target_id, depth, mode, snapshot_commit, snapshot_sha256, manifest_sha256, config_sha256"
        " FROM assessments WHERE id=?",
        (assessment_id,),
    ).fetchone()
    if row is None:
        raise NotFound(f"no assessment {assessment_id}", code="assessment_not_found")
    cats = {c.catalog_id: c for c in load_pinned(store, conn, assessment_id)}
    if catalog_id not in cats:
        raise NotFound(f"assessment does not pin catalog {catalog_id}", code="catalog_not_pinned")
    cat = cats[catalog_id]
    profile = bound_profile(conn, assessment_id)
    profile_sel = profile.selection(catalog_id) if profile is not None else None
    if profile_sel is not None and max_level is not None:
        raise ValidationFailed(
            f"assessment is bound to applicability profile {profile.profile_id if profile else ''}; "
            "its selection cannot be overridden",
            code="profile_bound",
        )
    sel = profile_sel or ApplicabilitySelection(catalog_id=catalog_id, max_level=max_level)
    excl = [
        Exclusion(
            catalog_id=r["catalog_id"],
            requirement_id=r["requirement_id"],
            justification=r["justification"],
            decided_by=r["decided_by"],
        )
        for r in conn.execute(
            "SELECT catalog_id, requirement_id, justification, decided_by FROM requirement_exclusions"
            " WHERE assessment_id=? AND catalog_id=? ORDER BY requirement_id",
            (assessment_id, catalog_id),
        )
    ]
    applicable, na = applicable_requirements(cat, sel, excl)
    unsure = selection_uncertainties(sel, applicable)
    profile_unsure = {u.requirement_id for u in unsure}
    unsure += [
        Uncertainty(catalog_id=catalog_id, requirement_id=r["requirement_id"], reason=r["reason"], decided_by="owner")
        for r in conn.execute(
            "SELECT requirement_id, reason FROM requirement_uncertainties WHERE assessment_id=? AND catalog_id=?"
            " ORDER BY requirement_id",
            (assessment_id, catalog_id),
        )
        if r["requirement_id"] not in profile_unsure
    ]
    na_ids = {e.requirement_id for e in na}
    unsure = [u for u in unsure if u.requirement_id not in na_ids]  # a NOT APPLICABLE decision resolves it
    evidence = {r["id"] for r in conn.execute("SELECT id FROM evidence WHERE assessment_id=?", (assessment_id,))}
    matrix = coverage_matrix(
        assessment_id,
        cat,
        applicable,
        na,
        results or [],
        uncertain=unsure,
        assessment_evidence_ids=evidence,
        not_tested_reason=NO_VERIFICATION_REASON,
    )
    pin = next(p for p in pinned_catalogs(conn, assessment_id) if p["catalog_id"] == catalog_id)
    binding = {
        "generated_by": f"SAFE {__version__} ({MILESTONE})",
        "target_id": row["target_id"],
        "depth": row["depth"],
        "mode": row["mode"],
        "snapshot_commit": row["snapshot_commit"],
        "snapshot_sha256": row["snapshot_sha256"],
        "authorization_manifest_sha256": row["manifest_sha256"],
        "config_sha256": row["config_sha256"],
        "catalog_pin": {"version": pin["version"], "normalized_sha256": pin["normalized_sha256"]},
        "catalog_source_revision": cat.source_revision,
        "applicability_profile": (
            {"profile_id": profile.profile_id, "version": profile.version, "sha256": profile_sha256(profile)}
            if profile is not None
            else None
        ),
        "selection": sel.model_dump(mode="json"),
        "verification_results": "none (no verification capability in this build)" if not results else "recorded",
    }
    return AssessmentCoverage(matrix, binding)
