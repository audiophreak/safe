"""The canonical report document (``safe-report/1``) of one assessment (M7).

Every format (JSON, SARIF, Markdown, HTML, CSV) renders this one document, so they cannot disagree. The
document separates evidence classes, states every coverage figure with its denominator, lists what was not
tested and why, and binds itself to exact identities (snapshot, configuration, manifest, catalogs, policy,
tools, audit-chain head) for reproducibility.

Profiles:

``private`` (default; stays local)
    Full detail: the target's local path, finding descriptions and evidence references. Secret-shaped
    strings are redacted in every profile; reports never need secret values.
``shareable`` (explicitly requested)
    Target names are replaced by pseudonyms; local paths, descriptions, decision notes and free-text
    justifications are removed; the home directory, the local user/host names, configured target names and
    any extra terms the owner supplies are redacted from every remaining string.

Credential columns (environment credentials, TLS keys, tokens) are never read here.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections import Counter
from typing import Any, Literal

from safe_framework.engine.controller import Engine
from safe_framework.governance import store as gov
from safe_framework.governance.model import CATEGORY_ORDER, CLASS_ORDER, SEVERITY_ORDER, ReleasePolicy
from safe_framework.redaction import redact_text
from safe_framework.reporting.collect import collect_controls, collect_findings
from safe_framework.standards.store import CatalogStore, pinned_catalogs
from safe_framework.store.migrations import LATEST_VERSION
from safe_framework.timeutil import now_iso
from safe_framework.version import __version__

Profile = Literal["private", "shareable"]
FORMAT = "safe-report/1"

CATEGORY_LABELS = {
    "confirmed_vulnerability": "Confirmed vulnerability (runtime-confirmed)",
    "confirmed_control_observation": "Confirmed control observation (configuration fact; not a vulnerability)",
    "suspected_vulnerability": "Suspected vulnerability (not confirmed)",
    "informational": "Informational",
    "refuted": "Refuted / rejected (not counted)",
}

CLASS_LABELS = {
    "runtime_confirmed": "Runtime-confirmed",
    "source_confirmed": "Source-confirmed (SAFE deterministic check; a control observation, not a vulnerability)",
    "source_supported": "Source-supported (model claim + deterministic scanner evidence)",
    "model_corroborated": "Model-corroborated hypothesis (model agreement only; not verification)",
    "suspected": "Suspected (scanner observation, model claim or unconfirmed runtime observation)",
    "refuted": "Refuted / rejected (not counted)",
}

NOT_ASSURANCE = (
    "SAFE reports what it tested with the evidence it holds. A completed assessment workflow does not establish "
    "comprehensive security assurance: untested requirements, excluded disciplines, unavailable tools and "
    "differences between test replicas and production limit every conclusion."
)


def _rows(conn: sqlite3.Connection, sql: str, args: tuple[Any, ...]) -> list[dict[str, Any]]:
    return [dict(r) for r in conn.execute(sql, args)]


def _loads(v: str | None, default: Any) -> Any:
    try:
        return json.loads(v) if v else default
    except (TypeError, ValueError):
        return default


def _remediation_advice(f: dict[str, Any], blocking: set[str]) -> tuple[int, str]:
    cls, sev = f["confirmation_class"], f["severity"]
    if f["ref"] in blocking:
        return 1, "Fix before release, then re-assess the new version to verify the fix (or record a risk acceptance)."
    if cls == "runtime_confirmed":
        return 2, "Fix, then re-assess to verify; established finding below the blocking severity."
    if cls == "source_confirmed":
        return 2, (
            "Correct the configuration, then re-assess to verify; confirmed control observation below the blocking "
            "severity."
        )
    if sev in ("critical", "high"):
        if f["source"] == "runtime":
            return 2, "Validate under an approved action (runtime) or dismiss with a recorded justification."
        return 2, "Verify deterministically or at runtime; dismiss with justification if it is a false positive."
    if sev == "medium":
        return 3, "Review and fix or dismiss with justification."
    return 4, "Review when convenient."


def build_report(
    engine: Engine,
    assessment_id: str,
    *,
    profile: Profile = "private",
    policy: ReleasePolicy | None = None,
    extra_redactions: tuple[str, ...] = (),
) -> dict[str, Any]:
    if profile not in ("private", "shareable"):
        raise ValueError("profile must be private or shareable")
    policy = policy or gov.load_release_policy(engine.config.governance.release_policy_file)
    conn = engine.conn()
    try:
        a = gov._assessment(conn, assessment_id)
        target = dict(conn.execute("SELECT * FROM targets WHERE id=?", (a["target_id"],)).fetchone())
        selection = conn.execute(
            "SELECT group_id, role, capabilities_json FROM assessment_selections WHERE assessment_id=?",
            (assessment_id,),
        ).fetchone()
        group = []
        if selection is not None and selection["group_id"]:
            group = _rows(
                conn,
                "SELECT s.assessment_id, s.role, t.name AS target_name, a.state FROM assessment_selections s"
                " JOIN assessments a ON a.id=s.assessment_id JOIN targets t ON t.id=a.target_id"
                " WHERE s.group_id=? ORDER BY s.assessment_id",
                (selection["group_id"],),
            )
        findings = collect_findings(conn, assessment_id)
        controls = collect_controls(conn, CatalogStore(engine.layout.state_dir), assessment_id)
        gate = gov.evaluate_release(conn, assessment_id, policy, findings, controls)
        phases = _rows(
            conn,
            "SELECT phase_key, state, availability, reason, run_epoch FROM phase_executions WHERE assessment_id=?"
            " ORDER BY run_epoch, ordinal, attempt",
            (assessment_id,),
        )
        scanners = _rows(
            conn,
            "SELECT adapter_id, tool_id, tool_version, tool_sha256, outcome, reason, sandbox_profile_sha256,"
            " snapshot_sha256, created_at FROM scanner_runs WHERE assessment_id=? ORDER BY adapter_id, created_at",
            (assessment_id,),
        )
        ai_sessions = _rows(
            conn,
            "SELECT id, provider, routes_json, simulated, state, challenge_planned, limitations_json, created_at"
            " FROM ai_sessions WHERE assessment_id=? ORDER BY created_at",
            (assessment_id,),
        )
        ai_requests = _rows(
            conn,
            "SELECT provider, requested_model, effective_models_json, count(*) AS requests FROM ai_requests"
            " WHERE assessment_id=? GROUP BY provider, requested_model, effective_models_json",
            (assessment_id,),
        )
        dyn = _rows(
            conn,
            "SELECT id, state, state_reason, selected_policy, provider, manifest_sha256, runtime_spec_sha256,"
            " runtime_spec_json, environment_id, limitations_json, created_at, finished_at FROM dynamic_sessions"
            " WHERE assessment_id=? ORDER BY created_at",
            (assessment_id,),
        )
        envs = _rows(
            conn,
            "SELECT id, session_id, environment_class, isolation, state, spec_sha256, image_digests_json,"
            " isolation_report_json, replica_json, created_at FROM runtime_environments WHERE assessment_id=?"
            " ORDER BY created_at",
            (assessment_id,),
        )
        actions = _rows(
            conn,
            "SELECT d.session_id, d.operation, d.policy_level, d.risk_class, d.capability, d.state, d.decision,"
            " count(*) AS n FROM dynamic_actions d JOIN dynamic_sessions s ON s.id=d.session_id"
            " WHERE s.assessment_id=? GROUP BY d.session_id, d.operation, d.policy_level, d.risk_class,"
            " d.capability, d.state, d.decision ORDER BY d.session_id, d.operation",
            (assessment_id,),
        )
        approvals = _rows(
            conn,
            "SELECT id, session_id, finding_id, action_id, binding_sha256, state, expires_at, created_at"
            " FROM approval_requests WHERE assessment_id=? ORDER BY created_at",
            (assessment_id,),
        )
        decisions = _rows(
            conn,
            "SELECT d.approval_id, d.decision, d.actor, d.created_at FROM approval_decisions d"
            " JOIN approval_requests r ON r.id=d.approval_id WHERE r.assessment_id=? ORDER BY d.id",
            (assessment_id,),
        )
        manifests = _rows(
            conn,
            "SELECT sha256, content_json, valid_until, created_at FROM authorization_manifests WHERE assessment_id=?",
            (assessment_id,),
        )
        outcome = conn.execute(
            "SELECT final_state, security_verdict, limitations_json, statistics_json FROM assessment_outcomes"
            " WHERE assessment_id=? ORDER BY run_epoch DESC LIMIT 1",
            (assessment_id,),
        ).fetchone()
        pins = pinned_catalogs(conn, assessment_id)
        acceptances = list(gov.list_acceptances(conn, target_id=a["target_id"]))
        remediation = gov.list_remediation(conn, target_id=a["target_id"])
        release_history = gov.list_decisions(conn, assessment_id)
        audit = gov.audit_entries(conn, assessment_id=assessment_id)
        chain = gov.verify_audit(conn)
        evidence_count = conn.execute(
            "SELECT count(*) AS n, coalesce(sum(size_bytes),0) AS b FROM evidence WHERE assessment_id=?",
            (assessment_id,),
        ).fetchone()
    finally:
        conn.close()

    simulated = a["mode"] == "simulated"
    blocking = {r for reason in gate.reasons if reason.code == "established_blocking_findings" for r in reason.refs}
    open_findings = [
        f for f in findings if f["confirmation_class"] != "refuted" and f["disposition"] != "false_positive"
    ]

    by_class: dict[str, dict[str, int]] = {c: dict.fromkeys(SEVERITY_ORDER, 0) for c in CLASS_ORDER}
    for f in findings:
        by_class[f["confirmation_class"]][f["severity"]] += 1
    recs = []
    for f in open_findings:
        prio, action = _remediation_advice(f, blocking)
        rem = next((r for r in remediation if r["finding_ref"] == f["ref"]), None)
        recs.append(
            {
                "priority": prio,
                "ref": f["ref"],
                "title": f["title"],
                "severity": f["severity"],
                "confirmation_class": f["confirmation_class"],
                "action": action,
                "remediation_state": rem["state"] if rem else None,
            }
        )
    recs.sort(key=lambda r: (r["priority"], -SEVERITY_ORDER[r["severity"]], r["ref"]))

    limitations: list[str] = []
    if simulated:
        limitations.append("SIMULATED assessment: engine validation only; no security analysis was performed")
    if outcome is not None:
        limitations += [str(x) for x in _loads(outcome["limitations_json"], [])]
    for s in ai_sessions:
        limitations += [f"AI session {s['id']}: {x}" for x in _loads(s["limitations_json"], [])]
    for s in dyn:
        limitations += [f"dynamic session {s['id']}: {x}" for x in _loads(s["limitations_json"], [])]
    for p in phases:
        if p["state"] in ("SKIPPED", "FAILED") or p["availability"] not in ("implemented",):
            limitations.append(
                f"phase {p['phase_key']}: {p['state']} ({p['availability']}): {p['reason'] or ''}".strip()
            )
    for m in controls["catalogs"]:
        if "summary" in m:
            nt = m["summary"]["not_tested"]
            limitations.append(
                f"{m['catalog_id']} {m['version']}: {nt['numerator']} of {nt['denominator']} applicable requirements"
                " NOT TESTED" + (" (synthetic test catalog: not a real standard)" if m.get("synthetic") else "")
            )
        elif "error" in m:
            limitations.append(f"{m['catalog_id']}: coverage unavailable ({m['error']})")
    limitations.append(NOT_ASSURANCE)

    residual = [
        {
            "source": "risk_acceptance",
            "acceptance_id": x["id"],
            "refs": x["refs"],
            "residual_risk": x["residual_risk"],
            "expires_at": x["expires_at"],
            "effective_state": x["effective_state"],
        }
        for x in acceptances
    ]
    residual += [
        {"source": "unverified_finding", "ref": f["ref"], "severity": f["severity"], "class": f["confirmation_class"]}
        for f in open_findings
        if f["confirmation_class"] not in ("runtime_confirmed", "source_confirmed")
        and f["severity"] in ("critical", "high")
    ]

    def tool_entry(r: dict[str, Any]) -> dict[str, Any]:
        return {k: r[k] for k in ("adapter_id", "tool_id", "tool_version", "tool_sha256", "outcome", "reason")}

    runtime_tools = sorted(
        {(x["operation"], x["capability"] or "", x["policy_level"]) for x in actions if x["operation"]}
    )
    doc: dict[str, Any] = {
        "format": FORMAT,
        "profile": profile,
        "generated_at": now_iso(),
        "generator": {"name": "SAFE", "version": __version__, "db_schema": LATEST_VERSION},
        "assessment": {
            "id": assessment_id,
            "mode": a["mode"],
            "simulated": simulated,
            "depth": a["depth"],
            "state": a["state"],
            "state_reason": a["state_reason"],
            "created_at": a["created_at"],
            "started_at": a["started_at"],
            "finished_at": a["finished_at"],
            "run_epoch": a["run_epoch"],
            "security_verdict_field": outcome["security_verdict"] if outcome is not None else None,
        },
        "executive_summary": {
            "release_decision": gate.decision.value,
            "headline": _headline(gate.decision.value, simulated, open_findings),
            "findings_by_class": {c: sum(v.values()) for c, v in by_class.items()},
            "open_established_blocking": len(blocking),
            "key_reasons": [r.message for r in gate.reasons[:5]],
            "statement": NOT_ASSURANCE,
        },
        "scope": {
            "targets": [
                {
                    "role": selection["role"] if selection is not None else "primary",
                    "id": target["id"],
                    "name": target["name"],
                    "kind": target["kind"],
                    "local_path": target["path"],
                    "identity_sha256": target["identity_sha256"],
                    "identity": _loads(target.get("identity_json"), None),
                    "snapshot_commit": a["snapshot_commit"],
                    "snapshot_sha256": a["snapshot_sha256"],
                    "registered_at": target["registered_at"],
                }
            ],
            "assessment_group": {"group_id": selection["group_id"], "members": group} if group else None,
            "selected_disciplines": _loads(selection["capabilities_json"], None) if selection is not None else None,
            "authorization_manifest_sha256": a["manifest_sha256"],
            "config_sha256": a["config_sha256"],
            "runtime_environments": [
                {
                    "id": e["id"],
                    "session_id": e["session_id"],
                    "environment_class": e["environment_class"],
                    "isolation": e["isolation"],
                    "state": e["state"],
                    "spec_sha256": e["spec_sha256"],
                    "image_digests": _loads(e["image_digests_json"], {}),
                }
                for e in envs
            ],
        },
        "methodology": {
            "description": (
                "Static: sandboxed deterministic scanners and SAFE source checks over a verified read-only snapshot. "
                "AI: model claims whose citations SAFE verified against the snapshot (never above source_supported). "
                "Dynamic: actions against disposable replicas under P1–P5 policy, approvals and manifest ceilings."
            ),
            "phases": phases,
            "testing_policies": [
                {
                    "session_id": s["id"],
                    "selected_policy": s["selected_policy"],
                    "state": s["state"],
                    "manifest_sha256": s["manifest_sha256"],
                    "runtime_spec_sha256": s["runtime_spec_sha256"],
                    "logical_origin": (_loads(s["runtime_spec_json"], {}) or {}).get("logical_origin"),
                }
                for s in dyn
            ],
            "evidence_classes": CLASS_LABELS,
        },
        "tools": {
            "scanners": [tool_entry(r) for r in scanners],
            "runtime_operations": [list(t) for t in runtime_tools],
        },
        "models": {
            "sessions": [
                {
                    "id": s["id"],
                    "provider": s["provider"],
                    "routes": _loads(s["routes_json"], {}),
                    "simulated": bool(s["simulated"]),
                    "state": s["state"],
                    "challenge_planned": bool(s["challenge_planned"]),
                }
                for s in ai_sessions
            ],
            "requests": [
                {
                    "provider": r["provider"],
                    "requested_model": r["requested_model"],
                    "effective_models": _loads(r["effective_models_json"], []),
                    "requests": r["requests"],
                }
                for r in ai_requests
            ],
            "note": "Model output is untrusted. Model agreement is never verification.",
        },
        "standards": [
            {
                "catalog_id": p["catalog_id"],
                "version": p["version"],
                "normalized_sha256": p["normalized_sha256"],
                "status": p["status"],
                "synthetic": bool(p["synthetic"]),
            }
            for p in pins
        ],
        "authorization": {
            "manifests": [
                {
                    "sha256": m["sha256"],
                    "valid_until": m["valid_until"],
                    "summary": _manifest_summary(_loads(m["content_json"], {})),
                }
                for m in manifests
            ],
            "approval_requests": approvals,
            "approval_decisions": decisions,
            "dynamic_actions": actions,
        },
        "findings": findings,
        "findings_summary": {
            "total": len(findings),
            "by_class_and_severity": by_class,
            # what the open findings are (a control observation is never counted as a confirmed vulnerability)
            "by_category": {
                c: sum(1 for f in open_findings if f["category"] == c) for c in CATEGORY_ORDER if c != "refuted"
            },
            "by_disposition": dict(Counter(f["disposition"] for f in findings)),
            "by_source": dict(Counter(f["source"] for f in findings)),
            "awaiting_validation": sum(1 for f in findings if f["awaiting_validation"]),
        },
        "verification_coverage": {
            "catalogs": [{k: v for k, v in m.items() if k != "rows"} for m in controls["catalogs"]],
            "checks": controls["checks"],
            "denominator_note": "Every ratio states its denominator: selected requirements minus NOT APPLICABLE.",
        },
        "controls": {
            "matrix": [r | {"catalog_id": m["catalog_id"]} for m in controls["catalogs"] for r in m.get("rows", [])],
            "verified": [r["ref"] for m in controls["catalogs"] for r in m.get("rows", []) if r["state"] == "PASS"],
            "failed": [r["ref"] for m in controls["catalogs"] for r in m.get("rows", []) if r["state"] == "FAIL"],
        },
        "production_applicability": [
            {"ref": f["ref"], "title": f["title"], "applicability": f["production_applicability"]}
            for f in findings
            if f["source"] == "runtime"
        ],
        "remediation": {"recommendations": recs, "tracking": remediation},
        "risk_acceptances": acceptances,
        "residual_risks": residual,
        "release": {
            "gate": gate.model_dump(mode="json"),
            "policy": policy.model_dump(mode="json"),
            "recorded_decisions": release_history,
        },
        "limitations": limitations,
        "reproducibility": {
            "safe_version": __version__,
            "snapshot_commit": a["snapshot_commit"],
            "snapshot_sha256": a["snapshot_sha256"],
            "config_sha256": a["config_sha256"],
            "authorization_manifest_sha256": a["manifest_sha256"],
            "catalog_pins": [f"{p['catalog_id']}@{p['version']}:{p['normalized_sha256']}" for p in pins],
            "release_policy": f"{policy.policy_id}@{policy.version}:{policy.sha256()}",
            "gate_inputs_sha256": gate.inputs_sha256,
            "tools": [f"{r['tool_id'] or r['adapter_id']}@{r['tool_version']}:{r['tool_sha256']}" for r in scanners],
            "evidence_files": evidence_count["n"],
            "evidence_bytes": evidence_count["b"],
            "regenerate": f"safe report {assessment_id} --profile {profile}",
        },
        "audit": {
            "entries": audit,
            "chain_head_sha256": chain["head_sha256"],
            "chain_entries": chain["entries"],
            "chain_ok": chain["ok"],
        },
    }
    if profile == "shareable":
        doc = _shareable(doc, target, extra_redactions)
    doc = _sanitize(doc)
    doc["integrity"] = {"content_sha256": content_sha256(doc)}
    return doc


def _headline(decision: str, simulated: bool, open_findings: list[dict[str, Any]]) -> str:
    if simulated:
        return "NOT ASSESSED: simulated engine-validation run; no security result exists."
    cat = Counter(f["category"] for f in open_findings)
    return (
        f"Release decision {decision}: {cat['confirmed_vulnerability']} confirmed vulnerability(ies), "
        f"{cat['confirmed_control_observation']} confirmed control observation(s), "
        f"{cat['suspected_vulnerability']} suspected vulnerability(ies) and {cat['informational']} informational "
        "finding(s) open under the release policy."
    )


def _manifest_summary(m: dict[str, Any]) -> dict[str, Any]:
    """Scope, ceilings and P5 rules (never free-form secrets)."""
    return {
        "scope": m.get("scope"),
        "authorized_by": m.get("authorized_by"),
        "valid_until": m.get("valid_until"),
        "targets": [t.get("name") for t in m.get("targets", []) if isinstance(t, dict)],
        "environments": [
            {k: e.get(k) for k in ("id", "environment_class", "policy_ceiling", "data_classification")}
            for e in m.get("environments", [])
            if isinstance(e, dict)
        ],
        "production_authorization": bool(m.get("production_authorization")),
        "p5_rules": [
            {k: r.get(k) for k in ("id", "environment_id", "technique_classes", "targets", "max_actions", "window_end")}
            for r in m.get("p5_rules", [])
            if isinstance(r, dict)
        ],
    }


def content_sha256(doc: dict[str, Any]) -> str:
    body = {k: v for k, v in doc.items() if k != "integrity"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def _sanitize(value: Any) -> Any:
    """Secret-shaped strings are redacted in every profile (reports never need secret values)."""
    if isinstance(value, str):
        return redact_text(value, max_len=20000)
    if isinstance(value, dict):
        return {k: _sanitize(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_sanitize(v) for v in value]
    return value


DROP_IN_SHAREABLE = {"local_path", "description", "decision_note", "justification", "reason_text", "identity"}


def _shareable(doc: dict[str, Any], target: dict[str, Any], extra: tuple[str, ...]) -> dict[str, Any]:
    import getpass
    import socket
    from pathlib import Path

    terms = [str(target["name"]), str(Path(target["path"]).name), *extra]
    for v in (getpass.getuser(), socket.gethostname().split(".")[0], str(Path.home())):
        if v and len(v) >= 3:
            terms.append(v)
    pats = [re.compile(re.escape(t), re.IGNORECASE) for t in sorted(set(terms), key=len, reverse=True) if len(t) >= 3]

    def walk(v: Any, key: str = "") -> Any:
        if isinstance(v, dict):
            return {
                k: ("[removed in shareable report]" if k in DROP_IN_SHAREABLE else walk(x, k)) for k, x in v.items()
            }
        if isinstance(v, list):
            return [walk(x, key) for x in v]
        if isinstance(v, str):
            out = v
            for p in pats:
                out = p.sub("[redacted]", out)
            return out
        return v

    out: dict[str, Any] = walk(doc)
    out["scope"]["targets"][0]["name"] = "target-1"
    for acc in out.get("risk_acceptances", []):
        acc["owner_identity"] = "[owner]"
    out["shareable_notice"] = (
        "Shareable profile: target names are pseudonymised; local paths, descriptions, notes and justifications "
        "are removed; local identifiers are redacted. Review before sharing; SAFE never uploads reports."
    )
    return out
