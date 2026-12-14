"""Normalized findings: stable identifiers, deduplication, CWE/CVE validation, CVSS 4.0 (M3).

Rules (scanner-strategy §4, AC-M3-03/10, STD-04):

* every finding keeps its **kind**: ``scanner_observation`` (a tool hit, not confirmed),
  ``source_confirmed`` (a configuration fact read directly from the target) or
  ``suspected_vulnerability`` (a known-vulnerable component; exploitability not established);
  verified security *controls* are separate records (``control_results``), never findings;
* the **fingerprint** is deterministic (discipline, location, weakness class or rule, advisory
  identity), so identical snapshots give identical identifiers; ``SAFE-…`` ids derive from it;
* observations that share a fingerprint are **deduplicated** into one finding while every
  underlying observation (tool, rule, raw record, evidence) is kept in ``finding_observations``;
* tool-claimed CWE ids are **validated** against the assessment's pinned CWE release (AC-M3-10):
  unknown ids, groupings/views, deprecated entries and "Prohibited" usage are refused,
  "Discouraged" is kept with a warning; without a pinned release nothing is presented as validated;
* CVE ids are syntax-checked and accepted only from the offline vulnerability record;
* CVSS 4.0 scores are computed by SAFE only from a **publisher-supplied** CVSS 4.0 vector with the
  imported FIRST tables; SAFE never invents vectors; CVSS 3.x vectors are recorded unscored.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
from dataclasses import dataclass
from typing import Any

from safe_framework.scanners.adapters import CheckRecord, RawFinding
from safe_framework.schemas.common import canonical_json
from safe_framework.standards import cvss4
from safe_framework.standards.cwe import CweVerdict, check_classification
from safe_framework.standards.models import NormalizedCatalog
from safe_framework.timeutil import now_iso

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass(frozen=True)
class Enrichment:
    cwe_catalog: NormalizedCatalog | None
    cvss_tables: cvss4.CvssTables | None
    osv_snapshot: str | None


def fingerprint(f: RawFinding, validated_cwe: tuple[str, ...]) -> str:
    if f.discipline == "sca":
        ident = ",".join(sorted(f.cve)) or f.rule
        parts = ["sca", f.path or "", str(f.detail.get("package", "")).lower(), str(f.detail.get("version", "")), ident]
    elif f.discipline == "secrets":
        parts = ["secrets", f.path or "", str(f.start_line or ""), f.rule]
    elif f.discipline == "configuration":
        parts = ["configuration", f.path or "", f.rule]
    elif f.discipline == "iac_config" and f.detail.get("resource"):
        # 1.2.0 improvement cycle: IaC findings are identified by file, resource and rule, not by line, so a finding
        # keeps its identity when lines above it change (remediation verification, history, baselines).
        parts = ["iac", f.path or "", str(f.detail["resource"]), f"{f.tool}:{f.rule}"]
    else:
        cls = validated_cwe[0] if validated_cwe else f"{f.tool}:{f.rule}"
        parts = ["sast", f.path or "", str(f.start_line or ""), cls]
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()


def stable_id(fp: str) -> str:
    return "SAFE-" + base64.b32encode(bytes.fromhex(fp)[:10]).decode()[:16]


def validate_cwes(
    claimed: tuple[str, ...], catalog: NormalizedCatalog | None
) -> tuple[tuple[str, ...], str, list[dict[str, str]]]:
    if not claimed:
        return (), "none claimed", []
    if catalog is None:
        return (
            (),
            "unvalidated: no CWE release pinned by the assessment",
            [{"cwe": c, "verdict": "unvalidated"} for c in claimed],
        )
    accepted: list[str] = []
    notes: list[dict[str, str]] = []
    for c in claimed:
        res = check_classification(catalog, c)
        notes.append({"cwe": c, "verdict": res.verdict.value, "reason": res.reason})
        if res.verdict in (CweVerdict.ACCEPTED, CweVerdict.ACCEPTED_WITH_REVIEW, CweVerdict.DISCOURAGED):
            accepted.append(c)
    return tuple(accepted), f"validated against {catalog.catalog_id}@{catalog.version}", notes


def cvss_for(f: RawFinding, tables: cvss4.CvssTables | None) -> dict[str, Any] | None:
    if not f.cvss_vectors:
        return None
    out: dict[str, Any] = {
        "vectors": [{"type": t, "vector": v} for t, v in f.cvss_vectors],
        "source": "advisory (publisher-supplied vectors)",
    }
    v4 = next((v for t, v in f.cvss_vectors if t == "CVSS_V4" and v.startswith("CVSS:4.0/")), None)
    if v4 and tables is not None:
        try:
            r = cvss4.score(v4, tables)
            out["cvss4"] = {
                "vector": v4,
                "score": r.score,
                "severity": r.severity,
                "nomenclature": r.nomenclature,
                "computed_by": f"SAFE with {r.tables_source}",
            }
        except Exception as exc:  # noqa: BLE001 - malformed advisory vectors are recorded, not fatal
            out["cvss4_error"] = str(exc)[:200]
    elif v4:
        out["cvss4"] = {"vector": v4, "score": None, "reason": "FIRST CVSS v4.0 tables not imported"}
    return out


def persist_scan(
    conn: sqlite3.Connection,
    *,
    assessment_id: str,
    run_id: str,
    findings: list[RawFinding],
    checks: list[CheckRecord],
    evidence_id: str | None,
    enrichment: Enrichment,
) -> dict[str, int]:
    """Insert (or merge into) findings, their observations and control results. Caller owns the transaction."""
    new = merged = 0
    fp_by_obs: dict[tuple[str, str], str] = {}
    for f in findings:
        cwes, status, notes = validate_cwes(f.cwe_claimed, enrichment.cwe_catalog)
        fp = fingerprint(f, cwes)
        fid = "fnd_" + hashlib.sha256(f"{assessment_id}\x1f{fp}".encode()).hexdigest()[:32]
        cves = [c for c in f.cve if CVE_RE.match(c)]
        detail = {
            **f.detail,
            "stable_id": stable_id(fp),
            "cwe_validation": notes,
            "advisories": list(f.advisories),
            "cve_source": f"osv-db {enrichment.osv_snapshot}" if cves else None,
            "tool": f.tool,
            "rule": f.rule,
        }
        cur = conn.execute(
            "INSERT OR IGNORE INTO findings(id, assessment_id, fingerprint, kind, discipline, title, severity, path,"
            " start_line, end_line, cwe_claimed_json, cwe_json, cwe_status, cve_json, cvss_json, detail_json,"
            " first_seen_run, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                fid,
                assessment_id,
                fp,
                f.kind,
                f.discipline,
                f.title[:300],
                f.severity,
                f.path,
                f.start_line,
                f.end_line,
                json.dumps(list(f.cwe_claimed)),
                json.dumps(list(cwes)),
                status,
                json.dumps(cves),
                json.dumps(cvss_for(f, enrichment.cvss_tables)) if f.cvss_vectors else None,
                canonical_json(detail),
                run_id,
                now_iso(),
            ),
        )
        if cur.rowcount:
            new += 1
        else:
            merged += 1
            row = conn.execute("SELECT severity FROM findings WHERE id=?", (fid,)).fetchone()
            if row is not None and SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[row["severity"]]:
                conn.execute("UPDATE findings SET severity=? WHERE id=?", (f.severity, fid))
        raw = canonical_json(f.raw)
        conn.execute(
            "INSERT OR IGNORE INTO finding_observations(finding_id, scanner_run_id, tool_rule, observation_sha256,"
            " raw_json, evidence_id) VALUES (?,?,?,?,?,?)",
            (fid, run_id, f"{f.tool}:{f.rule}", hashlib.sha256(raw.encode()).hexdigest(), raw, evidence_id),
        )
        if f.discipline == "configuration":
            fp_by_obs[(f.rule, f.path or "")] = fid
    for c in checks:
        conn.execute(
            "INSERT OR IGNORE INTO control_results(assessment_id, scanner_run_id, check_id, path, outcome, detail,"
            " finding_id, evidence_id) VALUES (?,?,?,?,?,?,?,?)",
            (
                assessment_id,
                run_id,
                c.check_id,
                c.path,
                c.outcome,
                c.detail[:500],
                fp_by_obs.get((c.check_id, c.path)),
                evidence_id,
            ),
        )
    return {"new": new, "merged": merged, "checks": len(checks)}


def list_findings(conn: sqlite3.Connection, assessment_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM findings WHERE assessment_id=? ORDER BY discipline, path, start_line, fingerprint",
        (assessment_id,),
    ).fetchall()
    out = []
    for r in rows:
        obs = conn.execute(
            "SELECT tool_rule, observation_sha256, evidence_id FROM finding_observations WHERE finding_id=?"
            " ORDER BY tool_rule, observation_sha256",
            (r["id"],),
        ).fetchall()
        detail = json.loads(r["detail_json"])
        out.append(
            {
                "id": detail.get("stable_id"),
                "fingerprint": r["fingerprint"],
                "kind": r["kind"],
                "discipline": r["discipline"],
                "title": r["title"],
                "severity": r["severity"],
                "path": r["path"],
                "start_line": r["start_line"],
                "end_line": r["end_line"],
                "cwe": json.loads(r["cwe_json"]),
                "cwe_claimed": json.loads(r["cwe_claimed_json"]),
                "cwe_status": r["cwe_status"],
                "cve": json.loads(r["cve_json"]),
                "cvss": json.loads(r["cvss_json"]) if r["cvss_json"] else None,
                "detail": detail,
                "observations": [dict(o) for o in obs],
            }
        )
    return out


def findings_document(conn: sqlite3.Connection, assessment_id: str) -> dict[str, Any]:
    runs = conn.execute(
        "SELECT adapter_id, tool_id, tool_version, tool_sha256, outcome, reason, coverage_json, inputs_json,"
        " sandbox_profile_sha256, snapshot_sha256 FROM scanner_runs WHERE assessment_id=?"
        " ORDER BY adapter_id, created_at",
        (assessment_id,),
    ).fetchall()
    row = conn.execute(
        "SELECT snapshot_sha256, snapshot_commit, mode, depth FROM assessments WHERE id=?", (assessment_id,)
    ).fetchone()
    return {
        "format": "safe-findings/1",
        "assessment_id": assessment_id,
        "mode": row["mode"] if row else None,
        "snapshot_sha256": row["snapshot_sha256"] if row else None,
        "scanner_runs": [
            {
                **{
                    k: r[k]
                    for k in (
                        "adapter_id",
                        "tool_id",
                        "tool_version",
                        "tool_sha256",
                        "outcome",
                        "reason",
                        "sandbox_profile_sha256",
                        "snapshot_sha256",
                    )
                },
                "coverage": json.loads(r["coverage_json"]),
                "inputs": json.loads(r["inputs_json"]),
            }
            for r in runs
        ],
        "findings": list_findings(conn, assessment_id),
        "security_verdict": "NOT_ASSESSED",
        "note": "Static scanner results only. Findings are observations, source-confirmed facts or suspected "
        "vulnerabilities; a clean scan never establishes that a requirement is met.",
    }
