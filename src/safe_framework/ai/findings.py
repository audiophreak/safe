"""AI findings: evidence verification, normalization, deduplication, correlation and status rules.

Statuses are assigned by these engine rules only — never taken from model output:

* ``rejected_invalid_evidence`` — a citation does not match the material sent in that request
  (unknown chunk, wrong path, lines outside the chunk, quote not found at those lines). Kept for
  audit, never reported as a weakness.
* ``ai_suspected`` — every citation verified against the snapshot-derived chunk; nothing else
  supports it. A model assertion alone never gets further than this.
* ``model_corroborated`` — an independent challenge model upheld it. **Model agreement is not
  evidence**: it never establishes source support or vulnerability verification (M5 refinement).
* ``source_supported`` — verified citations **and** demonstrable deterministic source evidence: a
  deterministic scanner finding at an overlapping location. Only engine-produced evidence counts.
* ``challenge_rejected`` — the independent challenge disputed it and no deterministic finding
  supports it.

Every finding also reports its evidence basis separately: ``model_corroboration`` (challenge
verdicts), ``source_evidence`` (deterministic finding ids) and ``runtime_evidence`` (runtime-
confirmed dynamic findings correlated by the engine, M5). Runtime confirmation is recorded on the
dynamic finding, never by changing an AI finding's status to "verified".

There is no "verified vulnerability" status in M4 (the database refuses one): runtime
confirmation needs M5 evidence rules. AI findings never carry CVSS scores (column constrained to
NULL): SAFE computes CVSS only from publisher-supplied vectors.

Severity (ADR-0047): the reviewer's ``proposed_severity`` is kept unchanged. The challenge (prompt v3) answers SAFE's
severity rubric; :mod:`safe_framework.ai.severity` validates the answers, builds and scores the vector with the pinned
FIRST tables and stores the assessment in the challenge record. The finding's ``severity`` is the rubric level when
that assessment is valid, otherwise the proposal; ``severity_source`` says which. Severity never changes a status.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from safe_framework.ai import normalize
from safe_framework.ai import severity as rubric
from safe_framework.ai.context import Chunk
from safe_framework.ai.schemas import (
    ChallengeResponse,
    ChallengeResponseV1,
    ChallengeResponseV2,
    EvidenceRef,
    ProposedFinding,
    ReviewResponse,
)
from safe_framework.policy.context import DeploymentContext
from safe_framework.redaction import redact_text
from safe_framework.scanners.findings import validate_cwes
from safe_framework.schemas.common import canonical_json
from safe_framework.standards import cvss4, mapping
from safe_framework.standards.mapping import (
    MAPPED,
    NOT_APPLICABLE,
    UNRESOLVED,
    UNSUPPORTED,
    validate_selection,
)
from safe_framework.standards.models import NormalizedCatalog
from safe_framework.timeutil import now_iso

MAX_CITED_LINES = 200


def _norm(s: str) -> str:
    return " ".join(s.split())


def check_evidence(ref: EvidenceRef, allowed: dict[str, Chunk]) -> str | None:
    """None when the citation matches the transmitted chunk; otherwise the reason it does not."""
    c = allowed.get(ref.chunk_id)
    if c is None:
        return f"chunk {ref.chunk_id} was not part of this request"
    if ref.path != c.path:
        return f"path does not match chunk {ref.chunk_id}"
    if ref.start_line > ref.end_line or ref.start_line < c.start_line or ref.end_line > c.end_line:
        return f"lines {ref.start_line}-{ref.end_line} are outside chunk {ref.chunk_id}"
    if ref.end_line - ref.start_line >= MAX_CITED_LINES:
        return "cited range is too large"
    quote = _norm(ref.quote)
    text = _norm(" ".join(c.line(n) for n in range(ref.start_line, ref.end_line + 1)))
    if not quote or quote not in text:
        return "quoted text was not found at the cited lines"
    return None


def _overlap(a0: int, a1: int, b0: int, b1: int) -> bool:
    return a0 <= b1 and b0 <= a1


def _fingerprint(
    session_id: str, f: ProposedFinding, cwes: tuple[str, ...], *, rejected: bool
) -> tuple[str, str, int, int]:
    first = min(f.evidence, key=lambda e: (e.path, e.start_line))
    # invalid-evidence records never merge with (and so never absorb) a properly evidenced finding
    key = (",".join(sorted(cwes)) or f.category.strip().lower()) + ("\x1frejected" if rejected else "")
    fp = hashlib.sha256(
        f"{session_id}\x1fai\x1f{first.path}\x1f{first.start_line}\x1f{first.end_line}\x1f{key}".encode()
    )
    return fp.hexdigest(), first.path, first.start_line, first.end_line


def _requirements(reqs: list[str], catalogs: list[NormalizedCatalog]) -> dict[str, Any]:
    if not reqs:
        return {"proposed": [], "validated": [], "status": "none"}
    if not catalogs:
        return {"proposed": reqs, "validated": [], "status": "unvalidated (no standards catalog pinned)"}
    # identifiers are compared in each catalog's canonical form (ASVS: "V1.2.3" and "1.2.3" are the same id); before
    # ADR-0046 they were compared verbatim, so every "V"-prefixed ASVS id was recorded as unknown
    ok = [r for r in reqs if any(mapping.canonical_id(c, r) is not None for c in catalogs)]
    return {
        "proposed": reqs,
        "validated": ok,
        "status": "validated against pinned catalogs",
        "unknown": [r for r in reqs if r not in ok],
    }


def persist_review(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    assessment_id: str,
    unit_key: str,
    request_id: str,
    model: str,
    response: ReviewResponse,
    allowed: dict[str, Chunk],
    scanner: list[dict[str, Any]],
    request_scanner_ids: set[str],
    cwe_catalog: NormalizedCatalog | None,
    catalogs: list[NormalizedCatalog],
    simulated: bool,
) -> dict[str, int]:
    """Record proposed findings of one review unit. The caller owns the transaction."""
    stats = {"new": 0, "merged": 0, "rejected": 0, "conflicts": 0}
    now = now_iso()
    for f in response.findings:
        errors = [e for e in (check_evidence(r, allowed) for r in f.evidence) if e]
        cwes, cwe_status, cwe_notes = validate_cwes(tuple(f.cwe), cwe_catalog)
        weakness = cwes or tuple(sorted(f.cwe))  # claimed CWEs when no release is pinned to validate against
        fp, path, lo, hi = _fingerprint(session_id, f, weakness, rejected=bool(errors))
        corroborated = (
            sorted(
                s["id"]
                for s in scanner
                if s["path"] == path
                and s["start_line"]
                and _overlap(lo, hi, int(s["start_line"]), int(s["end_line"] or s["start_line"]))
            )
            if not errors
            else []
        )
        status = "rejected_invalid_evidence" if errors else ("source_supported" if corroborated else "ai_suspected")
        obs = {
            "unit_key": unit_key,
            "request_id": request_id,
            "model": model,
            "confidence": f.confidence,
            "description": redact_text(f.description, max_len=4000),
            "evidence": [r.model_dump() for r in f.evidence],
            "evidence_errors": errors,
            "related_scanner_findings_claimed": f.related_scanner_findings,
            "related_scanner_findings_in_request": sorted(set(f.related_scanner_findings) & request_scanner_ids),
            "cwe_validation": cwe_notes,
        }
        fid = "aif_" + fp[:32]
        row = conn.execute("SELECT observations_json, status FROM ai_findings WHERE id=?", (fid,)).fetchone()
        if row is not None:
            observations = json.loads(row["observations_json"])
            if any(o["request_id"] == request_id and o["evidence"] == obs["evidence"] for o in observations):
                continue  # same response processed twice (idempotent)
            observations.append(obs)
            conn.execute(
                "UPDATE ai_findings SET observations_json=?, updated_at=? WHERE id=?",
                (canonical_json(observations), now, fid),
            )
            stats["merged"] += 1
            continue
        conn.execute(
            "INSERT INTO ai_findings(id, session_id, assessment_id, fingerprint, stable_id, status, title, category,"
            " proposed_severity, confidence, path, start_line, end_line, cwe_claimed_json, cwe_json, cwe_status,"
            " requirements_json, evidence_json, corroborated_by_json, conflicts_json, challenge_json, cvss_json,"
            " simulated, observations_json, created_at, updated_at, identity_key)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,NULL,?,?,?,?,?)",
            (
                fid,
                session_id,
                assessment_id,
                fp,
                "SAFE-AI-" + fp[:12].upper(),
                status,
                redact_text(f.title, max_len=200),
                f.category[:64],
                f.proposed_severity,
                f.confidence,
                path,
                lo,
                hi,
                json.dumps(f.cwe),
                json.dumps(list(cwes)),
                cwe_status,
                canonical_json(_requirements(list(f.requirements), catalogs)),
                canonical_json([r.model_dump() for r in f.evidence]),
                json.dumps(corroborated),
                "[]",
                int(simulated),
                canonical_json([obs]),
                now,
                now,
                normalize.identity_key(path, normalize.family([*cwes, *f.cwe], f.category), lo),
            ),
        )
        stats["rejected" if errors else "new"] += 1
        if errors:
            continue
        others = conn.execute(
            "SELECT id, stable_id, cwe_json, cwe_claimed_json, proposed_severity, start_line, end_line, conflicts_json"
            " FROM ai_findings"
            " WHERE session_id=? AND path=? AND id<>? AND status<>'rejected_invalid_evidence'",
            (session_id, path, fid),
        ).fetchall()
        mine: list[str] = []
        for o in others:
            if not _overlap(lo, hi, int(o["start_line"]), int(o["end_line"])):
                continue
            theirs_cwe = set(json.loads(o["cwe_json"])) or set(json.loads(o["cwe_claimed_json"]))
            if theirs_cwe != set(weakness) or o["proposed_severity"] != f.proposed_severity:
                mine.append(o["stable_id"])
                theirs = sorted({*json.loads(o["conflicts_json"]), "SAFE-AI-" + fp[:12].upper()})
                conn.execute("UPDATE ai_findings SET conflicts_json=? WHERE id=?", (json.dumps(theirs), o["id"]))
        if mine:
            stats["conflicts"] += 1
            conn.execute("UPDATE ai_findings SET conflicts_json=? WHERE id=?", (json.dumps(sorted(mine)), fid))
    return stats


def persist_challenge(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    unit_key: str,
    model: str,
    reviewer_models: set[str],
    response: ChallengeResponse | ChallengeResponseV2 | ChallengeResponseV1,
    refs: dict[str, str],
    allowed: dict[str, Chunk],
    standards: dict[str, list[dict[str, Any]]] | None = None,
    requirements_catalog: NormalizedCatalog | None = None,
    cvss_tables: cvss4.CvssTables | None = None,
    deployment_context: DeploymentContext | None = None,
) -> dict[str, int]:
    stats = {"upheld": 0, "disputed": 0, "insufficient_evidence": 0, "ignored": 0}
    mapped_stats = {f"mapping_{k}": 0 for k in (MAPPED, NOT_APPLICABLE, UNRESOLVED, UNSUPPORTED)}
    now = now_iso()
    for v in response.verdicts:
        fid = refs.get(v.finding_ref)
        row = conn.execute("SELECT * FROM ai_findings WHERE id=? AND session_id=?", (fid, session_id)).fetchone()
        if (
            fid is None
            or row is None
            or row["status"] not in ("ai_suspected", "model_corroborated", "source_supported")
        ):
            stats["ignored"] += 1
            continue
        ev_errors = [e for e in (check_evidence(r, allowed) for r in v.evidence) if e]
        corroborated = bool(json.loads(row["corroborated_by_json"]))
        status = row["status"]
        if v.verdict == "upheld" and not corroborated:
            status = "model_corroborated"  # agreement between models is not source evidence
        elif v.verdict == "disputed" and not corroborated:
            status = "challenge_rejected"
        challenge = {
            "verdict": v.verdict,
            "rationale": redact_text(v.rationale, max_len=4000),
            "model": model,
            "unit_key": unit_key,
            "independent_model": model not in reviewer_models,
            "evidence": [r.model_dump() for r in v.evidence],
            "evidence_errors": ev_errors,
            "note": "deterministic corroboration outweighs a dispute"
            if v.verdict == "disputed" and corroborated
            else None,
        }
        sev = getattr(v, "severity", None)
        if sev is not None:
            assessment = rubric.assess(
                sev.metrics.model_dump(),
                rationale=redact_text(sev.rationale, max_len=4000),
                model=model,
                unit_key=unit_key,
                tables=cvss_tables,
                context=deployment_context,
            )
            challenge["severity"] = assessment
            key = "severity_rubric_valid" if assessment["valid"] else "severity_rubric_invalid"
            stats[key] = stats.get(key, 0) + 1
        requirements = json.loads(row["requirements_json"])
        sm = getattr(v, "standards", None)
        if sm is not None:
            offered = (standards or {}).get(v.finding_ref, [])
            decision = validate_selection(
                sm.status, [r.model_dump() for r in sm.requirements], offered, requirements_catalog
            )
            requirements["grounded"] = {
                **decision,
                "catalog": (
                    f"{requirements_catalog.catalog_id} {requirements_catalog.version}"
                    if requirements_catalog is not None
                    else None
                ),
                "answered_status": sm.status,
                "rationale": redact_text(sm.rationale, max_len=4000),
                "candidates": [{"id": c["id"], "source": c.get("source", "retrieval")} for c in offered],
                "model": model,
                "unit_key": unit_key,
                "method": "ADR-0046 grounded mapping: pinned-catalog candidates, model selection, SAFE validation",
            }
            mapped_stats[f"mapping_{decision['status']}"] += 1
        conn.execute(
            "UPDATE ai_findings SET status=?, challenge_json=?, requirements_json=?, updated_at=? WHERE id=?",
            (status, canonical_json(challenge), canonical_json(requirements), now, fid),
        )
        stats[v.verdict] += 1
    return {**stats, **mapped_stats} if any(mapped_stats.values()) else stats


def list_ai_findings(conn: sqlite3.Connection, session_id: str) -> list[dict[str, Any]]:
    out = []
    for r in conn.execute(
        "SELECT * FROM ai_findings WHERE session_id=? ORDER BY status, path, start_line, fingerprint", (session_id,)
    ):
        obs = json.loads(r["observations_json"])
        challenge = json.loads(r["challenge_json"]) if r["challenge_json"] else None
        assessment = (challenge or {}).get("severity")
        severity, severity_source = rubric.final_severity(r["proposed_severity"], assessment)
        out.append(
            {
                "id": r["stable_id"],
                # M11 C3: session-independent identity for cross-run comparison (bookkeeping, never evidence).
                # Read-only evaluation tools open preserved pre-V9 stores without migrating them.
                # sqlite3.Row membership tests values, not column names, so keys() is required here.
                "identity_key": r["identity_key"] if "identity_key" in r.keys() else None,  # noqa: SIM118
                "status": r["status"],
                "title": r["title"],
                "category": r["category"],
                "description": obs[0]["description"] if obs else "",
                "severity": severity,
                "severity_source": severity_source,
                "proposed_severity": r["proposed_severity"],
                "severity_assessment": assessment,
                "confidence": r["confidence"],
                "path": r["path"],
                "start_line": r["start_line"],
                "end_line": r["end_line"],
                "cwe": json.loads(r["cwe_json"]),
                "cwe_claimed": json.loads(r["cwe_claimed_json"]),
                "cwe_status": r["cwe_status"],
                "requirements": json.loads(r["requirements_json"]),
                "evidence": json.loads(r["evidence_json"]),
                "corroborated_by": json.loads(r["corroborated_by_json"]),
                "conflicts_with": json.loads(r["conflicts_json"]),
                "challenge": challenge,
                "evidence_basis": {
                    "model_corroboration": [challenge["verdict"]] if challenge else [],
                    "source_evidence": json.loads(r["corroborated_by_json"]),
                    "runtime_evidence": json.loads(r["runtime_evidence_json"]),
                },
                "cvss": None,
                "cvss_note": "no CVSS: SAFE scores only publisher-supplied vectors; AI findings have none",
                "simulated": bool(r["simulated"]),
                "observations": len(obs),
                "verification": "not independently verified (runtime confirmation requires M5 evidence rules)",
            }
        )
    return out
