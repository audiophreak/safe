"""Cross-target correlation of runtime findings (TGT-03/08, AC-M5-16) and the AI runtime-evidence basis.

A runtime-confirmed finding on the replica is linked to static (scanner) and AI findings of the
source target when they name the same weakness class. Each correlation records its basis:

* ``provenance_verified`` (strong target relation): SAFE itself built the replica offline from the
  assessed snapshot commit. The *finding* match is by weakness class only, and that is stated in the
  assumption. Confidence is MEDIUM, never HIGH.
* ``declared`` (weak): the runtime specification's production reference is only an operator
  declaration. Such correlations are labelled weak with LOW confidence.

A linked AI finding receives the dynamic finding id in its ``runtime_evidence`` basis. Its status
is not changed: runtime evidence is shown next to model and source evidence, never folded into a
"verified" AI status.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from safe_framework.engine.controller import Engine
from safe_framework.schemas.common import canonical_json
from safe_framework.schemas.targets import Correlation, CorrelationBasis, CorrelationLink
from safe_framework.store import repo
from safe_framework.store.db import write_tx
from safe_framework.timeutil import now_iso

CLASS_CWE: dict[str, str] = {
    "reflected_xss": "CWE-79",
    "server_side_request_forgery": "CWE-918",
    "open_redirect": "CWE-601",
    "insecure_direct_object_reference": "CWE-639",
    "missing_authentication": "CWE-306",
    "information_disclosure": "CWE-200",
    "missing_security_headers": "CWE-693",
}


def correlate(engine: Engine, session_id: str) -> list[dict[str, Any]]:
    conn = engine.conn()
    out: list[dict[str, Any]] = []
    try:
        s = conn.execute("SELECT * FROM dynamic_sessions WHERE id=?", (session_id,)).fetchone()
        if s is None or not s["environment_id"]:
            return out
        env = conn.execute(
            "SELECT replica_json FROM runtime_environments WHERE id=?", (s["environment_id"],)
        ).fetchone()
        replica = json.loads(env["replica_json"] or "{}") if env else {}
        spec = json.loads(s["runtime_spec_json"])
        declared = (spec.get("production_reference") or {}).get("source") == "operator_declaration"
        for f in conn.execute(
            "SELECT * FROM dynamic_findings WHERE session_id=? AND status='runtime_confirmed'", (session_id,)
        ).fetchall():
            cwe = CLASS_CWE.get(f["finding_class"])
            dyn_ev = tuple(json.loads(f["evidence_json"])) or ()
            if not cwe or not dyn_ev:
                continue
            static = [
                r["id"]
                for r in conn.execute(
                    "SELECT id FROM findings WHERE assessment_id=? AND (cwe_json LIKE ? OR cwe_claimed_json LIKE ?)",
                    (s["assessment_id"], f'%"{cwe}"%', f'%"{cwe}"%'),
                )
            ]
            ai = list(
                conn.execute(
                    "SELECT id, runtime_evidence_json FROM ai_findings WHERE assessment_id=? AND status !="
                    " 'rejected_invalid_evidence' AND (cwe_json LIKE ? OR cwe_claimed_json LIKE ?)",
                    (s["assessment_id"], f'%"{cwe}"%', f'%"{cwe}"%'),
                ).fetchall()
            )
            source_ids = tuple(static + [r["id"] for r in ai])
            if source_ids:
                c = Correlation(
                    id=repo.new_id("cor"),
                    finding_id=f["stable_id"],
                    links=(
                        CorrelationLink(target_identity_id=s["target_id"], evidence_ids=source_ids),
                        CorrelationLink(target_identity_id=s["environment_id"], evidence_ids=dyn_ev),
                    ),
                    basis=CorrelationBasis.PROVENANCE_VERIFIED,
                    confidence="MEDIUM",
                    assumption=f"replica built by SAFE from snapshot commit {replica.get('snapshot_commit', '?')}; "
                    f"findings matched by weakness class {cwe} only (location not proven)",
                    created_at=datetime.now(UTC),
                )
                out.append(_store(conn, s["assessment_id"], c, "strong"))
                with write_tx(conn):
                    for r in ai:
                        ev = sorted(set(json.loads(r["runtime_evidence_json"])) | {f["stable_id"]})
                        conn.execute(
                            "UPDATE ai_findings SET runtime_evidence_json=? WHERE id=?", (json.dumps(ev), r["id"])
                        )
            if declared:
                prod = "prd_" + hashlib.sha256(canonical_json(spec["production_reference"]).encode()).hexdigest()[:24]
                c = Correlation(
                    id=repo.new_id("cor"),
                    finding_id=f["stable_id"],
                    links=(
                        CorrelationLink(target_identity_id=s["environment_id"], evidence_ids=dyn_ev),
                        CorrelationLink(target_identity_id=prod, evidence_ids=dyn_ev),
                    ),
                    basis=CorrelationBasis.DECLARED,
                    confidence="LOW",
                    assumption="operator declared that the replica corresponds to the production release; not "
                    "verified by digest or provenance",
                    created_at=datetime.now(UTC),
                )
                out.append(_store(conn, s["assessment_id"], c, "weak"))
    finally:
        conn.close()
    return out


def _store(conn: Any, aid: str, c: Correlation, strength: str) -> dict[str, Any]:
    with write_tx(conn):
        conn.execute(
            "INSERT INTO correlations(id, assessment_id, correlation_json, basis, strength, created_at)"
            " VALUES (?,?,?,?,?,?)",
            (c.id, aid, c.model_dump_json(), c.basis.value, strength, now_iso()),
        )
    return {
        "id": c.id,
        "finding_id": c.finding_id,
        "basis": c.basis.value,
        "strength": strength,
        "label": "weak basis (operator declaration)" if strength == "weak" else "provenance verified by SAFE",
        "confidence": c.confidence,
        "assumption": c.assumption,
    }
