"""Governance persistence (M7): hash-chained audit, dispositions, risk acceptance, remediation, release decisions.

**Who may decide.** Every write here requires an :class:`OwnerActor`, which only the CLI command handlers and
the authenticated, CSRF-checked console routes construct. AI providers, model output, target content and
background workers never construct one. Model output cannot accept a risk, record a release decision, mark
a fix verified or change the release policy: those code paths do not take model input at all.

**Audit chain.** Every governance write appends one ``governance_audit`` entry in the same transaction. The
entry hash covers ``seq``, time, actor, action, subjects, payload and the previous entry's hash. The table
is append-only (triggers refuse UPDATE/DELETE). :func:`verify_audit` recomputes the chain; reports carry its
head hash so an exported copy anchors it. An attacker with write access to the database and to SAFE's
code can still rewrite history; the chain detects corruption and edits that are not re-chained.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal, cast

import yaml

from safe_framework.errors import AuthorizationDenied, Conflict, NotFound, ValidationFailed
from safe_framework.fsutil import check_private_file
from safe_framework.governance.model import (
    DEFAULT_POLICY,
    SEVERITY_ORDER,
    ConfirmationClass,
    Disposition,
    GateAcceptance,
    GateControl,
    GateFinding,
    GateInputs,
    GateResult,
    ReleasePolicy,
    evaluate,
)
from safe_framework.store.db import write_tx
from safe_framework.store.repo import new_id
from safe_framework.timeutil import now_iso

GENESIS = "0" * 64


@dataclass(frozen=True)
class OwnerActor:
    """The local owner acting through the CLI or an authenticated console session. Never a model."""

    channel: Literal["cli", "console"]
    detail: str = "local"

    def __post_init__(self) -> None:
        if self.channel not in ("cli", "console"):
            raise AuthorizationDenied("governance decisions are reserved to the owner (CLI or console)")

    def __str__(self) -> str:
        return f"owner-{self.channel}:{self.detail}"


def require_owner(actor: object) -> OwnerActor:
    if not isinstance(actor, OwnerActor):
        raise AuthorizationDenied(
            "governance decisions are reserved to the owner; models, providers and automation cannot make them",
            code="governance_owner_only",
        )
    return actor


# ---------------------------------------------------------------------------------------------- audit chain
def _entry_hash(e: dict[str, Any]) -> str:
    body = {k: e[k] for k in ("seq", "created_at", "actor", "action", "assessment_id", "target_id", "subject")}
    body["payload"] = json.loads(e["payload_json"])
    body["prev"] = e["prev_sha256"]
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def append_audit(
    conn: sqlite3.Connection,
    actor: OwnerActor | str,
    action: str,
    subject: str,
    payload: dict[str, Any],
    *,
    assessment_id: str | None = None,
    target_id: str | None = None,
) -> int:
    """Append one chained entry. Call inside the caller's write transaction."""
    last = conn.execute("SELECT seq, entry_sha256 FROM governance_audit ORDER BY seq DESC LIMIT 1").fetchone()
    e: dict[str, Any] = {
        "seq": (last["seq"] + 1) if last else 1,
        "created_at": now_iso(),
        "actor": str(actor),
        "action": action,
        "assessment_id": assessment_id,
        "target_id": target_id,
        "subject": subject,
        "payload_json": json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str),
        "prev_sha256": last["entry_sha256"] if last else GENESIS,
    }
    e["entry_sha256"] = _entry_hash(e)
    conn.execute(
        "INSERT INTO governance_audit (seq, created_at, actor, action, assessment_id, target_id, subject,"
        " payload_json, prev_sha256, entry_sha256) VALUES (:seq,:created_at,:actor,:action,:assessment_id,"
        ":target_id,:subject,:payload_json,:prev_sha256,:entry_sha256)",
        e,
    )
    return int(e["seq"])


def verify_audit(conn: sqlite3.Connection) -> dict[str, Any]:
    problems: list[str] = []
    prev = GENESIS
    n = 0
    expected_seq = 1
    for r in conn.execute("SELECT * FROM governance_audit ORDER BY seq"):
        n += 1
        e = dict(r)
        if e["seq"] != expected_seq:
            problems.append(f"sequence gap before {e['seq']}")
        expected_seq = e["seq"] + 1
        if e["prev_sha256"] != prev:
            problems.append(f"entry {e['seq']}: previous-hash link broken")
        if _entry_hash(e) != e["entry_sha256"]:
            problems.append(f"entry {e['seq']}: content does not match its hash")
        prev = e["entry_sha256"]
    return {"entries": n, "head_sha256": prev, "ok": not problems, "problems": problems}


def audit_entries(conn: sqlite3.Connection, *, assessment_id: str | None = None) -> list[dict[str, Any]]:
    q = "SELECT * FROM governance_audit"
    rows = (
        conn.execute(q + " WHERE assessment_id=? ORDER BY seq", (assessment_id,))
        if assessment_id
        else conn.execute(q + " ORDER BY seq")
    )
    return [{**dict(r), "payload": json.loads(r["payload_json"])} for r in rows]


# ---------------------------------------------------------------------------------------------- policy
def load_release_policy(path: str | None) -> ReleasePolicy:
    """The built-in default, or an owner-supplied private YAML file (validated; unknown keys refused)."""
    if not path:
        return DEFAULT_POLICY
    p = Path(path)
    if not p.is_absolute():
        raise ValidationFailed("governance.release_policy_file must be an absolute path")
    check_private_file(p)
    raw = p.read_bytes()
    if len(raw) > 64 * 1024:
        raise ValidationFailed("release policy file is too large")
    try:
        data = yaml.safe_load(raw.decode("utf-8"))
        return ReleasePolicy.model_validate(data)
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ValidationFailed("release policy file is not valid YAML") from exc
    except ValueError as exc:
        raise ValidationFailed(f"invalid release policy: {str(exc)[:500]}") from exc


# ---------------------------------------------------------------------------------------------- helpers
def _assessment(conn: sqlite3.Connection, aid: str) -> sqlite3.Row:
    row = conn.execute(
        "SELECT a.*, t.identity_sha256 AS target_identity FROM assessments a JOIN targets t ON t.id=a.target_id"
        " WHERE a.id=?",
        (aid,),
    ).fetchone()
    if row is None:
        raise NotFound(f"no assessment {aid}", code="assessment_not_found")
    return cast(sqlite3.Row, row)


def version_identity(row: sqlite3.Row) -> str | None:
    """The identity a decision or acceptance binds to: the assessed snapshot (exact target version)."""
    v = row["snapshot_sha256"] or row["target_identity"]
    return str(v) if v else None


def _finding_index(conn: sqlite3.Connection, aid: str) -> dict[str, dict[str, Any]]:
    from safe_framework.reporting.collect import collect_findings

    return {f["ref"]: f for f in collect_findings(conn, aid)}


def _text(value: str, what: str, minimum: int) -> str:
    v = (value or "").strip()
    if len(v) < minimum:
        raise ValidationFailed(f"{what} is required (at least {minimum} characters)", code="governance_field_missing")
    if len(v) > 4000:
        raise ValidationFailed(f"{what} is too long", code="governance_field_too_long")
    return v


# ---------------------------------------------------------------------------------------------- dispositions
ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "open": {"false_positive", "fix_claimed"},
    "reopened": {"false_positive", "fix_claimed"},
    "false_positive": {"reopened"},
    "fix_claimed": {"reopened"},
}


def set_disposition(
    conn: sqlite3.Connection, actor: object, assessment_id: str, ref: str, disposition: str, reason: str
) -> dict[str, Any]:
    owner = require_owner(actor)
    reason = _text(reason, "a reason", 10)
    if disposition not in ("false_positive", "fix_claimed", "reopened"):
        raise ValidationFailed(
            "disposition must be false_positive, fix_claimed or reopened (fixes are verified only by re-assessment)",
            code="invalid_disposition",
        )
    a = _assessment(conn, assessment_id)
    findings = _finding_index(conn, assessment_id)
    if ref not in findings:
        raise NotFound(f"no finding {ref} in {assessment_id}", code="finding_not_found")
    current = findings[ref]["disposition"]
    if disposition not in ALLOWED_TRANSITIONS.get(current, set()):
        raise Conflict(f"cannot change disposition from {current} to {disposition}", code="invalid_disposition_change")
    with write_tx(conn):
        seq = append_audit(
            conn,
            owner,
            "finding.disposition",
            ref,
            {"from": current, "to": disposition, "reason": reason},
            assessment_id=assessment_id,
            target_id=a["target_id"],
        )
        conn.execute(
            "INSERT INTO finding_dispositions (assessment_id, finding_ref, disposition, reason, actor, audit_seq,"
            " created_at) VALUES (?,?,?,?,?,?,?)",
            (assessment_id, ref, disposition, reason, str(owner), seq, now_iso()),
        )
        if disposition == "fix_claimed":
            rid = new_id("rem")
            conn.execute(
                "INSERT INTO remediation_records (id, target_id, finding_ref, origin_assessment_id, state, description,"
                " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT (origin_assessment_id, finding_ref)"
                " DO UPDATE SET state='fix_claimed', description=excluded.description, updated_at=excluded.updated_at",
                (rid, a["target_id"], ref, assessment_id, "fix_claimed", reason, now_iso(), now_iso()),
            )
    return {"ref": ref, "from": current, "to": disposition, "audit_seq": seq}


# ---------------------------------------------------------------------------------------------- risk acceptance
def accept_risk(
    conn: sqlite3.Connection,
    actor: object,
    assessment_id: str,
    *,
    refs: list[str],
    owner_identity: str | None,
    justification: str,
    compensating_controls: list[str],
    residual_risk: str,
    expires_at: str,
    review_by: str,
    policy: ReleasePolicy,
    control_refs: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Record an auditable risk acceptance. It never changes a finding or a control result."""
    owner = require_owner(actor)
    if not owner_identity or not owner_identity.strip():
        raise ValidationFailed(
            "set governance.owner_identity in the configuration before accepting risks", code="owner_identity_missing"
        )
    justification = _text(justification, "a justification", 20)
    residual_risk = _text(residual_risk, "the residual risk", 10)
    comp = [c.strip() for c in compensating_controls if c and c.strip()]
    if not comp:
        raise ValidationFailed(
            'list the compensating controls (write "none" explicitly if there are none)',
            code="governance_field_missing",
        )
    if not refs or len(set(refs)) != len(refs):
        raise ValidationFailed("name each finding or control reference exactly once", code="governance_field_missing")
    now = datetime.now(UTC)
    try:
        exp = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        rev = datetime.fromisoformat(review_by.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationFailed("expires_at and review_by must be ISO-8601 timestamps") from exc
    if exp.tzinfo is None or rev.tzinfo is None:
        raise ValidationFailed("expires_at and review_by need a time zone (e.g. Z)")
    if exp <= now:
        raise ValidationFailed("the acceptance must expire in the future", code="acceptance_expiry_invalid")
    if exp > now + timedelta(days=policy.risk_acceptance_max_days):
        raise ValidationFailed(
            f"the release policy allows acceptances of at most {policy.risk_acceptance_max_days} days",
            code="acceptance_expiry_invalid",
        )
    if not now < rev <= exp:
        raise ValidationFailed("review_by must lie between now and the expiry", code="acceptance_review_invalid")
    a = _assessment(conn, assessment_id)
    ident = version_identity(a)
    if a["mode"] == "simulated" or not ident:
        raise ValidationFailed(
            "risks can be accepted only on a real assessment bound to an exact target version",
            code="acceptance_not_bindable",
        )
    findings = _finding_index(conn, assessment_id)
    controls = control_refs or {}
    limit = SEVERITY_ORDER[policy.risk_acceptance_max_severity]
    resolved: list[dict[str, Any]] = []
    for ref in refs:
        if ref in findings:
            f = findings[ref]
            if f["confirmation_class"] == ConfirmationClass.REFUTED.value:
                raise ValidationFailed(f"{ref} is refuted; there is no risk to accept", code="acceptance_ref_invalid")
            sev = f["severity"]
        elif ref in controls:
            sev = "high"
            if controls[ref] != "FAIL":
                raise ValidationFailed(f"{ref} is {controls[ref]}, not FAIL", code="acceptance_ref_invalid")
        else:
            raise NotFound(
                f"{ref} is not a finding or failed control of {assessment_id}", code="acceptance_ref_invalid"
            )
        if SEVERITY_ORDER[sev] > limit:
            raise ValidationFailed(
                f"{ref} is {sev}; the release policy permits acceptance up to {policy.risk_acceptance_max_severity}",
                code="acceptance_above_policy_limit",
            )
        resolved.append({"ref": ref, "severity": sev})
    rid = new_id("rsk")
    record = {
        "id": rid,
        "assessment_id": assessment_id,
        "target_id": a["target_id"],
        "target_identity_sha256": ident,
        "refs": resolved,
        "owner_identity": owner_identity.strip(),
        "justification": justification,
        "compensating_controls": comp,
        "residual_risk": residual_risk,
        "accepted_at": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "expires_at": exp.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "review_by": rev.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "policy": {"id": policy.policy_id, "version": policy.version, "sha256": policy.sha256()},
    }
    with write_tx(conn):
        seq = append_audit(
            conn, owner, "risk.accept", rid, record, assessment_id=assessment_id, target_id=a["target_id"]
        )
        conn.execute(
            "INSERT INTO risk_acceptances (id, assessment_id, target_id, target_identity_sha256, refs_json,"
            " owner_identity, justification, compensating_controls_json, residual_risk, accepted_at, expires_at,"
            " review_by, state, policy_id, policy_version, audit_seq) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                rid,
                assessment_id,
                a["target_id"],
                ident,
                json.dumps([r["ref"] for r in resolved]),
                record["owner_identity"],
                justification,
                json.dumps(comp),
                residual_risk,
                record["accepted_at"],
                record["expires_at"],
                record["review_by"],
                "active",
                policy.policy_id,
                policy.version,
                seq,
            ),
        )
    return {**record, "state": "active", "audit_seq": seq}


def revoke_acceptance(conn: sqlite3.Connection, actor: object, acceptance_id: str, reason: str) -> dict[str, Any]:
    owner = require_owner(actor)
    reason = _text(reason, "a revocation reason", 10)
    row = conn.execute("SELECT * FROM risk_acceptances WHERE id=?", (acceptance_id,)).fetchone()
    if row is None:
        raise NotFound(f"no risk acceptance {acceptance_id}", code="acceptance_not_found")
    if row["state"] == "revoked":
        raise Conflict("already revoked", code="acceptance_revoked")
    with write_tx(conn):
        seq = append_audit(
            conn,
            owner,
            "risk.revoke",
            acceptance_id,
            {"reason": reason},
            assessment_id=row["assessment_id"],
            target_id=row["target_id"],
        )
        conn.execute(
            "UPDATE risk_acceptances SET state='revoked', revoked_at=?, revoked_by=?, revocation_reason=? WHERE id=?",
            (now_iso(), str(owner), reason, acceptance_id),
        )
    return {"id": acceptance_id, "state": "revoked", "audit_seq": seq}


def review_acceptance(conn: sqlite3.Connection, actor: object, acceptance_id: str, note: str) -> dict[str, Any]:
    """Record a periodic review. A review never extends an acceptance: a new acceptance is needed for that."""
    owner = require_owner(actor)
    note = _text(note, "a review note", 10)
    row = conn.execute("SELECT * FROM risk_acceptances WHERE id=?", (acceptance_id,)).fetchone()
    if row is None:
        raise NotFound(f"no risk acceptance {acceptance_id}", code="acceptance_not_found")
    reviews = json.loads(row["reviews_json"])
    entry = {"at": now_iso(), "by": str(owner), "note": note}
    with write_tx(conn):
        seq = append_audit(
            conn,
            owner,
            "risk.review",
            acceptance_id,
            entry,
            assessment_id=row["assessment_id"],
            target_id=row["target_id"],
        )
        conn.execute(
            "UPDATE risk_acceptances SET reviews_json=? WHERE id=?",
            (json.dumps([*reviews, {**entry, "audit_seq": seq}]), acceptance_id),
        )
    return {"id": acceptance_id, "review": entry, "audit_seq": seq}


def list_acceptances(conn: sqlite3.Connection, *, target_id: str | None = None) -> list[dict[str, Any]]:
    now = datetime.now(UTC)
    q = "SELECT * FROM risk_acceptances"
    rows = (
        conn.execute(q + " WHERE target_id=? ORDER BY accepted_at", (target_id,))
        if target_id
        else conn.execute(q + " ORDER BY accepted_at")
    )
    out = []
    for r in rows:
        d = dict(r)
        d["refs"] = json.loads(d.pop("refs_json"))
        d["compensating_controls"] = json.loads(d.pop("compensating_controls_json"))
        d["reviews"] = json.loads(d.pop("reviews_json"))
        expired = datetime.fromisoformat(d["expires_at"].replace("Z", "+00:00")) <= now
        d["effective_state"] = "revoked" if d["state"] == "revoked" else ("expired" if expired else "active")
        d["review_overdue"] = (
            d["effective_state"] == "active" and datetime.fromisoformat(d["review_by"].replace("Z", "+00:00")) <= now
        )
        out.append(d)
    return out


# ---------------------------------------------------------------------------------------------- remediation
def _iac_inventory(conn: sqlite3.Connection, assessment_id: str, path: str) -> set[str] | None:
    """Resource keys of ``path`` recorded by the assessment's IaC scan (None when not recorded)."""
    row = conn.execute(
        "SELECT coverage_json FROM scanner_runs WHERE assessment_id=? AND adapter_id='semgrep-iac'"
        " ORDER BY created_at DESC, id DESC LIMIT 1",
        (assessment_id,),
    ).fetchone()
    if row is None:
        return None
    inv = (json.loads(row["coverage_json"] or "{}") or {}).get("iac_resources")
    if not isinstance(inv, dict):
        return None
    return set(inv.get(path) or [])


def _same_weakness_elsewhere(conn: sqlite3.Connection, origin_id: str, new_id: str, ref: str) -> list[str]:
    """Refs in the new assessment that may be the origin's static finding moved or renamed, so a fix is not shown.

    Code (SAST) findings: the same rule in the same file at any line (a weakness that only moved keeps its rule).
    Dependency findings: the same package still affected by one of the same advisories, at any version and in any
    manifest. IaC findings with a resource identity (1.2.0 improvement cycle): the same rule in the same file on the
    same resource, on a finding without a resource identity, or on another resource when the original resource no
    longer exists in the new version (it may have been renamed); the same rule on *another, still-existing* resource is
    a different instance and does not hide the fix.
    """
    fp = ref.split(":", 1)[1]
    old = conn.execute(
        "SELECT f.discipline, f.path, f.detail_json, o.tool_rule FROM findings f"
        " JOIN finding_observations o ON o.finding_id = f.id WHERE f.assessment_id=? AND f.fingerprint=?",
        (origin_id, fp),
    ).fetchall()
    if not old:
        return []
    rules = sorted({r["tool_rule"] for r in old})
    discipline = old[0]["discipline"]
    detail = json.loads(old[0]["detail_json"] or "{}")
    if discipline == "sca":
        package = str(detail.get("package") or "").lower()
        rows = conn.execute(
            "SELECT DISTINCT f.fingerprint, f.detail_json FROM findings f JOIN finding_observations o"
            " ON o.finding_id = f.id WHERE f.assessment_id=? AND f.discipline='sca' AND o.tool_rule IN"
            " (SELECT value FROM json_each(?)) ORDER BY f.fingerprint",
            (new_id, json.dumps(rules)),
        ).fetchall()
        return [
            f"static:{r['fingerprint']}"
            for r in rows
            if str(json.loads(r["detail_json"] or "{}").get("package") or "").lower() == package
        ]
    rows = conn.execute(
        "SELECT DISTINCT f.fingerprint, f.detail_json FROM findings f JOIN finding_observations o"
        " ON o.finding_id = f.id WHERE f.assessment_id=? AND f.discipline=? AND f.path IS ? AND o.tool_rule IN"
        " (SELECT value FROM json_each(?)) ORDER BY f.fingerprint",
        (new_id, discipline, old[0]["path"], json.dumps(rules)),
    ).fetchall()
    resource = detail.get("resource") if discipline == "iac_config" else None
    if not resource:
        return [f"static:{r['fingerprint']}" for r in rows]
    inventory = _iac_inventory(conn, new_id, str(old[0]["path"] or ""))
    still_exists = inventory is not None and resource in inventory
    out = []
    for r in rows:
        other = json.loads(r["detail_json"] or "{}").get("resource")
        if not other or other == resource or not still_exists:
            out.append(f"static:{r['fingerprint']}")
    return out


def _usable_runs(rows: list[sqlite3.Row], path: str | None) -> list[sqlite3.Row]:
    """Runs whose result can show a fix: succeeded runs, and (1.2.0 improvement cycle) a dependency scan that is
    partial only because manifests of ecosystems without an offline database were present, when the database was fresh
    and the finding's own manifest was among the scanned sources. A stale database, errors or a missing manifest never
    count."""
    from safe_framework.scanners.adapters import OSV_DB_STALE_DAYS

    out = []
    for r in rows:
        if r["outcome"] in ("succeeded_findings", "succeeded_clean"):
            out.append(r)
            continue
        if r["outcome"] != "partial" or r["adapter_id"] != "osv-scanner":
            continue
        cov = json.loads(r["coverage_json"] or "{}") or {}
        age = cov.get("db_age_days")
        if (
            cov.get("unmatched_manifests")
            and isinstance(age, int)
            and age <= OSV_DB_STALE_DAYS
            and path is not None
            and path in (cov.get("sources") or [])
        ):
            out.append(r)
    return out


def verify_remediation(
    conn: sqlite3.Connection, actor: object, remediation_id: str, verifying_assessment_id: str
) -> dict[str, Any]:
    """Re-test evidence decides; a claim alone never verifies a fix.

    ``fixed_verified`` needs: the same target, a later real (non-simulated) assessment of a *different* target
    version that completed, the finding absent there, **and** passing evidence that the check which found it
    actually ran there (the same deterministic tool succeeded, or the runtime validation refuted it). Model
    findings cannot be verified by a model's silence: without deterministic or runtime evidence the result is
    ``inconclusive``.
    """
    owner = require_owner(actor)
    rec = conn.execute("SELECT * FROM remediation_records WHERE id=?", (remediation_id,)).fetchone()
    if rec is None:
        raise NotFound(f"no remediation record {remediation_id}", code="remediation_not_found")
    origin = _assessment(conn, rec["origin_assessment_id"])
    new = _assessment(conn, verifying_assessment_id)
    ref = rec["finding_ref"]
    basis: dict[str, Any] = {"origin_assessment": origin["id"], "verifying_assessment": new["id"]}
    result: str
    if new["target_id"] != origin["target_id"]:
        raise ValidationFailed(
            "the verifying assessment must assess the same target", code="remediation_target_mismatch"
        )
    if new["created_at"] <= origin["created_at"] or new["id"] == origin["id"]:
        raise ValidationFailed("the verifying assessment must be a later re-assessment", code="remediation_not_later")
    if new["mode"] == "simulated":
        result, basis["reason"] = "inconclusive", "simulated assessments are never evidence"
    elif new["state"] not in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS"):
        result, basis["reason"] = "inconclusive", f"verifying assessment is {new['state']}"
    elif version_identity(new) == version_identity(origin):
        result, basis["reason"] = "inconclusive", "the target version is unchanged, so no fix was assessed"
    else:
        present = _finding_index(conn, new["id"])
        if ref in present and present[ref]["confirmation_class"] != ConfirmationClass.REFUTED.value:
            result, basis["reason"] = "still_present", "the finding was detected again"
        else:
            source = ref.split(":", 1)[0]
            old = _finding_index(conn, origin["id"]).get(ref)
            if source == "static" and old is not None:
                tools = old["tools"]
                ran = _usable_runs(
                    conn.execute(
                        "SELECT id, adapter_id, tool_id, outcome, coverage_json FROM scanner_runs WHERE assessment_id=?"
                        " AND (tool_id IN (SELECT value FROM json_each(?)) OR adapter_id IN"
                        " (SELECT value FROM json_each(?))) AND outcome IN ('succeeded_findings','succeeded_clean',"
                        "'partial')",
                        (new["id"], json.dumps(tools), json.dumps(tools)),
                    ).fetchall(),
                    old.get("path"),
                )
                moved = _same_weakness_elsewhere(conn, origin["id"], new["id"], ref)
                if ran and moved and old.get("discipline") == "sca":
                    # 1.2.0 improvement cycle: an advisory that still affects the package at its new version (or in
                    # another manifest) is the same weakness, not an open question.
                    result, basis["reason"] = (
                        "still_present",
                        "the same advisory still affects this package on the new version",
                    )
                    basis["same_rule_findings"] = moved
                elif ran and moved:
                    # Static fingerprints include the line, so an unfixed weakness that only moved would otherwise
                    # look fixed (1.2.0 correction): the same rule still fires in the same file, so no fix is shown.
                    result, basis["reason"] = (
                        "inconclusive",
                        "the same rule still reports this file on the new version (the line changed) or on a resource "
                        "that may be the renamed original; a fix is not shown",
                    )
                    basis["same_rule_findings"] = moved
                elif ran:
                    result = "fixed_verified"
                    basis["reason"] = (
                        "the same deterministic tool ran successfully on the new version and did not report it"
                    )
                    basis["passing_runs"] = [{k: r[k] for k in ("id", "adapter_id", "tool_id", "outcome")} for r in ran]
                else:
                    result, basis["reason"] = (
                        "inconclusive",
                        f"the tool(s) that found it ({tools}) did not run successfully",
                    )
            elif source == "runtime" and ref in present:
                result = "fixed_verified"
                basis["reason"] = "runtime validation refuted it on the new version"
            elif source == "runtime":
                result, basis["reason"] = "inconclusive", "the runtime check was not repeated on the new version"
            else:
                result, basis["reason"] = (
                    "inconclusive",
                    "a model no longer reporting a claim is not evidence of a fix; re-test deterministically",
                )
    new_state = {"fixed_verified": "fixed_verified", "still_present": "verification_failed"}.get(result, rec["state"])
    with write_tx(conn):
        seq = append_audit(
            conn,
            owner,
            "remediation.verify",
            remediation_id,
            {"finding_ref": ref, "result": result, "basis": basis},
            assessment_id=verifying_assessment_id,
            target_id=rec["target_id"],
        )
        conn.execute(
            "INSERT INTO remediation_verifications (remediation_id, assessment_id, result, basis_json, audit_seq,"
            " created_at) VALUES (?,?,?,?,?,?)",
            (remediation_id, verifying_assessment_id, result, json.dumps(basis, default=str), seq, now_iso()),
        )
        conn.execute(
            "UPDATE remediation_records SET state=?, updated_at=? WHERE id=?", (new_state, now_iso(), remediation_id)
        )
    return {"remediation_id": remediation_id, "result": result, "state": new_state, "basis": basis, "audit_seq": seq}


def list_remediation(
    conn: sqlite3.Connection, *, target_id: str | None = None, assessment_id: str | None = None
) -> list[dict[str, Any]]:
    out = []
    for r in conn.execute(
        "SELECT * FROM remediation_records WHERE (? IS NULL OR target_id=?) AND (? IS NULL OR origin_assessment_id=?)"
        " ORDER BY created_at",
        (target_id, target_id, assessment_id, assessment_id),
    ):
        d = dict(r)
        d["verifications"] = [
            {**dict(v), "basis": json.loads(v["basis_json"])}
            for v in conn.execute(
                "SELECT assessment_id, result, basis_json, audit_seq, created_at FROM remediation_verifications"
                " WHERE remediation_id=? ORDER BY id",
                (r["id"],),
            )
        ]
        for v in d["verifications"]:
            v.pop("basis_json", None)
        out.append(d)
    return out


# ---------------------------------------------------------------------------------------------- release gate
def gate_inputs(
    conn: sqlite3.Connection, assessment_id: str, findings: list[dict[str, Any]], controls: dict[str, Any]
) -> GateInputs:
    from safe_framework.reporting.collect import verification_totals

    a = _assessment(conn, assessment_id)
    ident = version_identity(a)
    verified, applicable = verification_totals(controls)
    ctrls: list[GateControl] = []
    for m in controls["catalogs"]:
        if "rows" in m and not m.get("synthetic"):
            ctrls += [GateControl(ref=r["ref"], state=r["state"]) for r in m["rows"]]
    ctrls += [GateControl(ref=c["ref"], state=c["state"]) for c in controls["checks"]]
    accs = [
        GateAcceptance(
            acceptance_id=r["id"],
            refs=tuple(json.loads(r["refs_json"])),
            target_id=r["target_id"],
            target_identity_sha256=r["target_identity_sha256"],
            expires_at=r["expires_at"],
            state=r["state"],
        )
        for r in conn.execute("SELECT * FROM risk_acceptances WHERE target_id=? ORDER BY id", (a["target_id"],))
    ]
    return GateInputs(
        assessment_id=assessment_id,
        simulated=a["mode"] == "simulated",
        assessment_state=a["state"],
        target_id=a["target_id"],
        target_identity_sha256=ident,
        findings=tuple(
            GateFinding(
                ref=f["ref"],
                severity=f["severity"],
                confirmation_class=ConfirmationClass(f["confirmation_class"]),
                disposition=Disposition(f["disposition"]),
                awaiting_validation=f["awaiting_validation"],
                title=f["title"][:200],
            )
            for f in findings
        ),
        controls=tuple({c.ref: c for c in ctrls}.values()),
        applicable_requirements=applicable,
        verified_requirements=verified,
        acceptances=tuple(accs),
    )


def evaluate_release(
    conn: sqlite3.Connection,
    assessment_id: str,
    policy: ReleasePolicy,
    findings: list[dict[str, Any]],
    controls: dict[str, Any],
) -> GateResult:
    return evaluate(gate_inputs(conn, assessment_id, findings, controls), policy, now_iso())


def record_decision(conn: sqlite3.Connection, actor: object, result: GateResult, assessment_id: str) -> dict[str, Any]:
    """Record the owner's release decision (the gate result as evaluated, never a model's opinion)."""
    owner = require_owner(actor)
    a = _assessment(conn, assessment_id)
    did = new_id("rel")
    payload = result.model_dump(mode="json")
    with write_tx(conn):
        seq = append_audit(
            conn, owner, "release.decision", did, payload, assessment_id=assessment_id, target_id=a["target_id"]
        )
        conn.execute(
            "INSERT INTO release_decisions (id, assessment_id, decision, policy_id, policy_version, policy_sha256,"
            " inputs_sha256, result_json, actor, audit_seq, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                did,
                assessment_id,
                result.decision.value,
                result.policy_id,
                result.policy_version,
                result.policy_sha256,
                result.inputs_sha256,
                json.dumps(payload),
                str(owner),
                seq,
                now_iso(),
            ),
        )
    return {"id": did, "decision": result.decision.value, "audit_seq": seq}


def list_decisions(conn: sqlite3.Connection, assessment_id: str) -> list[dict[str, Any]]:
    out = []
    for r in conn.execute(
        "SELECT * FROM release_decisions WHERE assessment_id=? ORDER BY created_at", (assessment_id,)
    ):
        d = dict(r)
        d["result"] = json.loads(d.pop("result_json"))
        out.append(d)
    return out
