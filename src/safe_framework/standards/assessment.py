"""Coverage of an assessment against its pinned catalogs (shared by the CLI and the local API).

Everything comes from the assessment's own immutable records: the pinned catalog versions
(verified against their pinned hashes), the bound applicability profile (stored whole), owner
NOT APPLICABLE and uncertainty decisions, and the assessment's own evidence ids. The binding block
names the target snapshot and authorization manifest the coverage belongs to.
"""

from __future__ import annotations

import json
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
from safe_framework.standards.methods import check_against, method_results_for, method_set_for
from safe_framework.standards.models import (
    CoverageMatrix,
    Exclusion,
    NormalizedCatalog,
    RequirementResult,
    ResultOutcome,
    Uncertainty,
)
from safe_framework.standards.profiles import bound_profile, profile_sha256
from safe_framework.standards.store import CatalogStore, load_pinned, pinned_catalogs
from safe_framework.version import MILESTONE, __version__

#: M2 has no verification sources (scanners M3, AI review M4, dynamic testing M5).
NO_VERIFICATION_REASON = "no verification capability in this build"
STATIC_NOT_TESTED_REASON = "no implemented check produced a result for this requirement (static scanners only)"


def control_results_for(
    conn: sqlite3.Connection, assessment_id: str, cat: NormalizedCatalog
) -> list[RequirementResult]:
    """Results for SAFE-authored controls from the M3 checks that verify them (AC-M3-11).

    * any failing check record → FAIL (with the finding or evidence);
    * every record passes and the check fully covers the control (``check_scope: full``) → PASS
      with the scanner evidence;
    * every record passes but the check covers only part of the control → PARTIALLY VERIFIED,
      with the uncovered part listed as a gap — a clean scanner result never becomes PASS;
    * no records (check did not run or found nothing applicable) → no result (NOT TESTED).
    """
    if cat.authority.value != "safe-authored":
        return []
    epoch_row = conn.execute("SELECT run_epoch FROM assessments WHERE id=?", (assessment_id,)).fetchone()
    epoch = int(epoch_row["run_epoch"]) if epoch_row else 0
    rows = conn.execute(
        "SELECT c.check_id, c.outcome, c.finding_id, c.detail, r.evidence_ids_json FROM control_results c"
        " JOIN scanner_runs r ON r.id = c.scanner_run_id WHERE c.assessment_id=? AND r.run_epoch=?"
        " ORDER BY c.check_id, c.path, c.detail",
        (assessment_id, epoch),
    ).fetchall()
    by_check: dict[str, list[sqlite3.Row]] = {}
    for r in rows:
        by_check.setdefault(r["check_id"], []).append(r)
    out: list[RequirementResult] = []
    for item in cat.items:
        check = (item.refs.get("check") or (None,))[0]
        if not item.text or check is None or check not in by_check:
            continue
        recs = [r for r in by_check[check] if r["outcome"] in ("pass", "fail")]
        if not recs:
            continue
        evidence = tuple(sorted({e for r in recs for e in json.loads(r["evidence_ids_json"])}))
        fails = [r for r in recs if r["outcome"] == "fail"]
        src = f"check {check}"
        if fails:
            findings = tuple(sorted({r["finding_id"] for r in fails if r["finding_id"]}))
            out.append(
                RequirementResult(
                    assessment_id=assessment_id,
                    catalog_id=cat.catalog_id,
                    requirement_id=item.id,
                    source=src,
                    outcome=ResultOutcome.FAIL,
                    finding_ids=findings,
                    evidence_ids=evidence,
                )
            )
        elif (item.refs.get("check_scope") or ("partial",))[0] == "full" and evidence:
            out.append(
                RequirementResult(
                    assessment_id=assessment_id,
                    catalog_id=cat.catalog_id,
                    requirement_id=item.id,
                    source=src,
                    outcome=ResultOutcome.PASS,
                    evidence_ids=evidence,
                )
            )
        elif evidence:
            gap = (item.refs.get("procedure") or ("remaining verification steps",))[0]
            out.append(
                RequirementResult(
                    assessment_id=assessment_id,
                    catalog_id=cat.catalog_id,
                    requirement_id=item.id,
                    source=src,
                    outcome=ResultOutcome.PARTIAL,
                    evidence_ids=evidence,
                    gaps=(f"check {check} covers only part of this control; remaining: {gap}"[:400],),
                )
            )
    return out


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
    finding_ids = {r["id"] for r in conn.execute("SELECT id FROM findings WHERE assessment_id=?", (assessment_id,))}
    reasons: dict[str, str] | None = None
    methods_info: dict[str, Any] | None = None
    if results is None:
        results = control_results_for(conn, assessment_id, cat)
        loaded = method_set_for(cat)
        if loaded is not None:
            missing = check_against(loaded, cat)
            if missing:
                # Never apply a method set to a catalog it was not written for (fail closed: requirements stay
                # NOT TESTED with the generic reason).
                methods_info = {**loaded.identity(), "applied": False, "reason": f"ids not in catalog: {missing[:5]}"}
            else:
                method_results, reasons = method_results_for(conn, assessment_id, cat, loaded)
                results = [*results, *method_results]
                methods_info = {**loaded.identity(), "applied": True}
    results = [r for r in results if r.requirement_id not in na_ids]
    matrix = coverage_matrix(
        assessment_id,
        cat,
        applicable,
        na,
        results or [],
        uncertain=unsure,
        assessment_evidence_ids=evidence,
        assessment_finding_ids=finding_ids,
        not_tested_reason=NO_VERIFICATION_REASON if row["mode"] != "static" else STATIC_NOT_TESTED_REASON,
        not_tested_reasons=reasons,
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
        "verification_results": "recorded (static checks)" if results else "none",
        "verification_methods": methods_info,
    }
    return AssessmentCoverage(matrix, binding)
