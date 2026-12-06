"""One read model of an assessment for the release gate, every report format and the console (M7).

All three finding sources (static scanners and SAFE checks, AI review, dynamic runtime testing) are unified
under stable references and SAFE's evidence classes (:mod:`safe_framework.governance.model`):

* ``static:<fingerprint>``: scanner observations, SAFE source-confirmed checks, suspected vulnerabilities;
* ``ai:<stable id>``: model claims with engine-verified citations (never above ``source_supported``);
* ``runtime:<stable id>``: dynamic findings (``runtime_confirmed`` only under M5 evidence rules).

Content stays exactly as recorded (it is hostile data): renderers are responsible for encoding it.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from safe_framework.ai import normalize
from safe_framework.ai.findings import list_ai_findings
from safe_framework.dynamic import session as dyn_session
from safe_framework.governance.model import (
    AWAITING_VALIDATION_STATES,
    CLASS_ORDER,
    SEVERITY_ORDER,
    ConfirmationClass,
    Disposition,
    categorize,
    classify_ai,
    classify_runtime,
    classify_static,
)
from safe_framework.policy.context import DeploymentContext, contextual_scanner_severity
from safe_framework.scanners.findings import findings_document
from safe_framework.standards.assessment import assessment_coverage
from safe_framework.standards.store import CatalogStore, pinned_catalogs


def latest_dispositions(conn: sqlite3.Connection, assessment_id: str) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for r in conn.execute(
        "SELECT finding_ref, disposition, reason, actor, created_at, audit_seq FROM finding_dispositions"
        " WHERE assessment_id=? ORDER BY id",
        (assessment_id,),
    ):
        out.setdefault(r["finding_ref"], []).append(dict(r))
    return out


def collect_findings(conn: sqlite3.Connection, assessment_id: str) -> list[dict[str, Any]]:
    """Every finding of the assessment, unified, with its evidence class and operator disposition history."""
    a = conn.execute("SELECT mode FROM assessments WHERE id=?", (assessment_id,)).fetchone()
    simulated = a is not None and a["mode"] == "simulated"
    history = latest_dispositions(conn, assessment_id)
    out: list[dict[str, Any]] = []
    trow = conn.execute(
        "SELECT t.deployment_context_json FROM assessments a JOIN targets t ON t.id = a.target_id WHERE a.id=?",
        (assessment_id,),
    ).fetchone()
    deployment = DeploymentContext.from_json(trow[0] if trow is not None else None)

    def add(item: dict[str, Any]) -> None:
        item["category"] = categorize(item["confirmation_class"], item["severity"]).value
        # M11 C3 (AC-M11-12): severity in the owner-declared deployment context, shown beside the original
        if item["source"] == "static":
            cs, basis = contextual_scanner_severity(
                item["severity"], {normalize.family(item.get("cwe") or [], item.get("discipline"))}, deployment
            )
        else:
            sa = (item.get("severity_basis") or {}) if isinstance(item.get("severity_basis"), dict) else {}
            notes = sa.get("context_adjustments") or []
            cs, basis = item["severity"], ("; ".join(notes) if notes else None)
        item["contextual_severity"] = cs
        item["contextual_basis"] = basis
        item["deployment_context"] = deployment.model_dump() if deployment.specified else None
        h = history.get(item["ref"], [])
        item["disposition"] = h[-1]["disposition"] if h else Disposition.OPEN.value
        item["disposition_history"] = h
        item["simulated"] = simulated or bool(item.get("simulated"))
        out.append(item)

    doc = findings_document(conn, assessment_id)
    adapters: dict[str, set[str]] = {}
    for r in conn.execute(
        "SELECT f.fingerprint, sr.adapter_id, sr.tool_id FROM findings f"
        " JOIN finding_observations fo ON fo.finding_id = f.id JOIN scanner_runs sr ON sr.id = fo.scanner_run_id"
        " WHERE f.assessment_id=?",
        (assessment_id,),
    ):
        adapters.setdefault(r["fingerprint"], set()).add(r["tool_id"] or r["adapter_id"])
    for f in doc["findings"]:
        rules = sorted({o["tool_rule"] for o in f["observations"]})
        add(
            {
                "ref": f"static:{f['fingerprint']}",
                "source": "static",
                "id": f["id"],
                "title": f["title"],
                "severity": f["severity"],
                "confirmation_class": classify_static(f["kind"]).value,
                "raw_status": f["kind"],
                "validation_state": None,
                "awaiting_validation": False,
                "discipline": f["discipline"],
                "path": f["path"],
                "start_line": f["start_line"],
                "end_line": f["end_line"],
                "location": f"{f['path']}:{f['start_line']}" if f["path"] and f["start_line"] else f["path"],
                "cwe": list(f["cwe"]),
                "cwe_status": f["cwe_status"],
                "cve": list(f["cve"]),
                "cvss": f["cvss"],
                "rules": rules,
                "tools": sorted(adapters.get(f["fingerprint"], set())),
                "evidence_ids": sorted({o["evidence_id"] for o in f["observations"] if o.get("evidence_id")}),
                "basis": {"deterministic": rules},
                "production_applicability": None,
                "description": (f.get("detail") or {}).get("message") if isinstance(f.get("detail"), dict) else None,
            }
        )
    for s in conn.execute("SELECT id FROM ai_sessions WHERE assessment_id=? ORDER BY id", (assessment_id,)):
        for f in list_ai_findings(conn, s["id"]):
            cls = classify_ai(f["status"])
            add(
                {
                    "ref": f"ai:{f['id']}",
                    "source": "ai",
                    "id": f["id"],
                    "session_id": s["id"],
                    "title": f["title"],
                    "severity": f["severity"],
                    # ADR-0047: where the severity came from; the reviewer's proposal is kept beside it
                    "severity_basis": _severity_basis(f),
                    "confirmation_class": cls.value,
                    "raw_status": f["status"],
                    "validation_state": None,
                    "awaiting_validation": False,
                    "discipline": f["category"],
                    "path": f["path"],
                    "start_line": f["start_line"],
                    "end_line": f["end_line"],
                    "location": f"{f['path']}:{f['start_line']}" if f["path"] else None,
                    "cwe": list(f["cwe"]),
                    "cwe_status": f["cwe_status"],
                    "cve": [],
                    "cvss": None,  # never a CVSS for model claims
                    "rules": [],
                    "tools": ["ai-review"],
                    "confidence": f["confidence"],
                    "evidence_ids": [],
                    "basis": f["evidence_basis"],
                    "production_applicability": None,
                    "description": f.get("description"),
                    "simulated": bool(f.get("simulated", False)),
                }
            )
    for s in conn.execute(
        "SELECT id, selected_policy FROM dynamic_sessions WHERE assessment_id=? ORDER BY id", (assessment_id,)
    ):
        for f in dyn_session.list_findings(conn, s["id"]):
            cls = classify_runtime(f["status"])
            awaiting = cls == ConfirmationClass.SUSPECTED and f["validation_state"] in AWAITING_VALIDATION_STATES
            add(
                {
                    "ref": f"runtime:{f['id']}",
                    "source": "runtime",
                    "id": f["id"],
                    "session_id": s["id"],
                    "title": f["title"],
                    "severity": f["severity"],
                    "confirmation_class": cls.value,
                    "raw_status": f["status"],
                    "validation_state": f["validation_state"],
                    "awaiting_validation": awaiting,
                    "discipline": f["finding_class"],
                    "path": None,
                    "start_line": None,
                    "end_line": None,
                    "location": f["location"],
                    "cwe": [],
                    "cwe_status": "none",
                    "cve": [],
                    "cvss": None,
                    "rules": [f["finding_class"]],
                    "tools": [f"dynamic ({s['selected_policy']})"],
                    "evidence_ids": [e for e in f["evidence"] if isinstance(e, str)],
                    "basis": {"runtime_evidence": f["evidence"], "validation_state": f["validation_state"]},
                    "production_applicability": f["production_applicability"],
                    "decision_note": f["decision_note"],
                    "description": None,
                }
            )
    out.sort(
        key=lambda x: (
            CLASS_ORDER.index(x["confirmation_class"]),
            -SEVERITY_ORDER[x["severity"]],
            x["source"],
            x["ref"],
        )
    )
    return out


def collect_controls(conn: sqlite3.Connection, store: CatalogStore, assessment_id: str) -> dict[str, Any]:
    """Coverage matrices of every pinned catalog plus SAFE check-level results, with explicit denominators."""
    matrices: list[dict[str, Any]] = []
    for pin in pinned_catalogs(conn, assessment_id):
        try:
            cov = assessment_coverage(store, conn, assessment_id, pin["catalog_id"])
        except Exception as exc:  # noqa: BLE001 - reported as a limitation, never as coverage
            matrices.append({"catalog_id": pin["catalog_id"], "version": pin["version"], "error": str(exc)[:300]})
            continue
        m = cov.matrix
        matrices.append(
            {
                "catalog_id": m.catalog_id,
                "version": m.catalog_version,
                "normalized_sha256": m.catalog_normalized_sha256,
                "original_sha256": m.catalog_original_sha256,
                "authority": m.catalog_authority.value
                if hasattr(m.catalog_authority, "value")
                else str(m.catalog_authority),
                "synthetic": m.synthetic_catalogs or bool(pin.get("synthetic")),
                "catalog_requirement_count": m.catalog_requirement_count,
                "summary": m.summary(),
                "counts": m.counts(),
                "rows": [
                    {
                        "ref": f"{r.catalog_id}:{r.requirement_id}",
                        "requirement_id": r.requirement_id,
                        "versioned_id": r.versioned_id,
                        "applicability": r.applicability.value
                        if hasattr(r.applicability, "value")
                        else str(r.applicability),
                        "state": r.state.value,
                        "reason": r.reason,
                        "evidence_ids": list(r.evidence_ids),
                        "finding_ids": list(r.finding_ids),
                        "gaps": list(r.gaps),
                    }
                    for r in m.rows
                ],
                "binding": cov.binding,
            }
        )
    checks: dict[str, dict[str, Any]] = {}
    for r in conn.execute(
        "SELECT check_id, path, outcome, detail, finding_id, evidence_id FROM control_results WHERE assessment_id=?"
        " ORDER BY check_id, path",
        (assessment_id,),
    ):
        c = checks.setdefault(r["check_id"], {"ref": f"check:{r['check_id']}", "pass": 0, "fail": 0, "observation": 0})
        c[r["outcome"]] += 1
    check_rows = []
    for c in sorted(checks.values(), key=lambda x: x["ref"]):
        state = "FAIL" if c["fail"] else ("PASS" if c["pass"] else "NOT TESTED")
        check_rows.append({**c, "state": state})
    return {"catalogs": matrices, "checks": check_rows}


def verification_totals(controls: dict[str, Any]) -> tuple[int, int]:
    """(verified PASS requirements, applicable requirements) across non-synthetic pinned catalogs.

    Synthetic (test) catalogs are reported but never count as verification of a real standard."""
    verified = applicable = 0
    for m in controls["catalogs"]:
        if "rows" not in m or m.get("synthetic"):
            continue
        for r in m["rows"]:
            if r["state"] == "NOT APPLICABLE":
                continue
            applicable += 1
            if r["state"] == "PASS":
                verified += 1
    return verified, applicable


def json_dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _severity_basis(f: dict[str, Any]) -> dict[str, Any]:
    """Severity provenance of an AI finding (ADR-0047): rubric level or reviewer proposal; never a CVSS score."""
    a = f.get("severity_assessment") or {}
    return {
        "source": f["severity_source"],
        "proposed": f["proposed_severity"],
        "rubric": (
            {k: a.get(k) for k in ("rubric", "valid", "vector", "score", "level", "model", "tables", "reason")}
            if a
            else None
        ),
        # M11 C3: what the owner-declared deployment context changed in the answered metrics (already in the level)
        "context_adjustments": list(a.get("context_adjustments") or []),
        "note": "rubric vector is SAFE's internal severity derivation, not a CVSS score of the finding",
    }
