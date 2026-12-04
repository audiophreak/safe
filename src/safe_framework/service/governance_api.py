"""Console API for M7: reports and exports, release gate, dispositions, risk acceptance, remediation, governance
audit, validated settings, multi-target groups and the scope/P5 view (UI-08/11/13/15/18).

Authorization: every route sits behind the service's Host/Origin/session checks; mutations additionally need
CSRF (gateway). **Governance writes require a console session** (the owner in the browser); the CLI bearer
token, which local automation may hold, cannot accept risks, record release decisions or change dispositions
through the API (the owner uses the CLI's own commands for that). Risk acceptance and decision recording also
need a typed confirmation. Nothing here reads model output, and the backend stays the authority: the console
only displays what these routes return.
"""

from __future__ import annotations

import json
import re
from typing import Annotated, Any, Literal

import yaml
from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from safe_framework.config import parse_config
from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.errors import AuthorizationDenied, Conflict, ValidationFailed
from safe_framework.fsutil import atomic_write_private
from safe_framework.governance import store as gov
from safe_framework.reporting.build import build_report
from safe_framework.reporting.collect import collect_controls, collect_findings
from safe_framework.reporting.export import export_reports, recorded_exports, verify_assessment
from safe_framework.reporting.render import EXTENSIONS, render
from safe_framework.standards.models import CATALOG_ID_RE
from safe_framework.standards.store import CatalogSelection, CatalogStore
from safe_framework.store import repo
from safe_framework.store.db import write_tx

ID = re.compile(r"^(asm|rsk|rem|grp)_[A-Za-z0-9]{6,64}$")
MEDIA = {
    "json": "application/json",
    "sarif": "application/sarif+json",
    "md": "text/markdown; charset=utf-8",
    "html": "text/html; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
}


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


ReportFormat = Literal["json", "sarif", "md", "html", "csv"]


def _all_formats() -> list[ReportFormat]:
    return ["json", "sarif", "md", "html", "csv"]


class ExportBody(_Body):
    profile: Literal["private", "shareable"] = "private"
    formats: list[ReportFormat] = Field(default_factory=_all_formats, min_length=1)
    redact: list[Annotated[str, Field(min_length=3, max_length=120)]] = Field(default_factory=list, max_length=20)


class DispositionBody(_Body):
    ref: str = Field(min_length=3, max_length=240)
    disposition: Literal["false_positive", "fix_claimed", "reopened"]
    reason: str = Field(min_length=10, max_length=4000)


class AcceptBody(_Body):
    refs: list[Annotated[str, Field(min_length=3, max_length=240)]] = Field(min_length=1, max_length=50)
    justification: str = Field(min_length=20, max_length=4000)
    compensating_controls: list[Annotated[str, Field(min_length=1, max_length=400)]] = Field(
        min_length=1, max_length=20
    )
    residual_risk: str = Field(min_length=10, max_length=4000)
    expires_at: str = Field(max_length=40)
    review_by: str = Field(max_length=40)
    confirm: str = Field(max_length=20)


class ReasonBody(_Body):
    reason: str = Field(min_length=10, max_length=4000)


class NoteBody(_Body):
    note: str = Field(min_length=10, max_length=4000)


class DecisionRecordBody(_Body):
    confirm: str = Field(max_length=60)


class VerifyFixBody(_Body):
    assessment: str = Field(min_length=8, max_length=64)


class RoutePatch(_Body):
    provider: Literal["fake", "manual", "claude_code", "anthropic_api"]
    model: str = Field(min_length=2, max_length=64)
    effort: Literal["low", "medium", "high", "xhigh", "max"]


class SettingsBody(_Body):
    ai_routes: dict[Literal["standard_review", "deep_review", "complex_reasoning", "challenge"], RoutePatch] | None = (
        None
    )
    max_concurrent_assessments: int | None = Field(default=None, ge=1, le=8)
    max_deep_assessments: int | None = Field(default=None, ge=1, le=4)
    keep_awake: bool | None = None
    owner_identity: str | None = Field(default=None, min_length=2, max_length=120)


class GroupTarget(_Body):
    target: str = Field(min_length=1, max_length=64)
    role: Literal["primary", "component", "dependency", "artifact", "container_image", "documentation", "related"]


class GroupBody(_Body):
    targets: list[GroupTarget] = Field(min_length=1, max_length=10)
    depth: Literal["quick", "standard", "deep"] = "standard"
    mode: Literal["static", "simulate"] = "static"
    capabilities: list[str] | None = Field(default=None, max_length=14)
    #: UI-02 (M8): the same baselines and applicability profile are pinned for every member
    catalogs: list[Annotated[str, Field(pattern=CATALOG_ID_RE)]] | None = Field(default=None, max_length=8)
    applicability_profile: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9-]{1,48}$")


def _id(value: str, prefix: str) -> str:
    if not ID.fullmatch(value) or not value.startswith(prefix + "_"):
        raise ValidationFailed("invalid identifier")
    return value


def _owner(request: Request) -> gov.OwnerActor:
    p = request.scope.get("state", {}).get("principal")
    if p is None or getattr(p, "kind", None) != "session":
        raise AuthorizationDenied(
            "governance decisions in the API need the owner's console session; use the CLI commands otherwise",
            code="governance_owner_only",
        )
    return gov.OwnerActor("console", f"session:{str(p.id)[:12]}")


def register(app: FastAPI, engine: Engine, *, actor: Any) -> None:
    def policy() -> Any:
        return gov.load_release_policy(engine.config.governance.release_policy_file)

    # ------------------------------------------------------------------------------------------ reports
    @app.get("/api/v1/assessments/{assessment_id}/report")
    def report(assessment_id: str, profile: Literal["private", "shareable"] = "private") -> dict[str, Any]:
        return build_report(engine, _id(assessment_id, "asm"), profile=profile)

    @app.get("/api/v1/assessments/{assessment_id}/report/{fmt}")
    def report_download(
        assessment_id: str,
        fmt: Literal["json", "sarif", "md", "html", "csv"],
        profile: Literal["private", "shareable"] = "private",
    ) -> Response:
        doc = build_report(engine, _id(assessment_id, "asm"), profile=profile)
        name = f"safe-{assessment_id}-{profile}-{EXTENSIONS[fmt]}"
        return Response(
            render(doc, fmt).encode("utf-8"),
            media_type=MEDIA[fmt],
            headers={
                "Content-Disposition": f'attachment; filename="{name}"',
                "X-Content-Type-Options": "nosniff",
                # never rendered in the console's origin, and inert even if opened directly: the gateway
                # prepends "sandbox" to its strict CSP when it sees this internal marker (stripped on the way out)
                "x-safe-csp-sandbox": "1",
                "Cache-Control": "no-store",
            },
        )

    @app.get("/api/v1/assessments/{assessment_id}/exports")
    def exports(assessment_id: str) -> dict[str, Any]:
        conn = engine.conn()
        try:
            return {"exports": recorded_exports(conn, _id(assessment_id, "asm"))}
        finally:
            conn.close()

    @app.post("/api/v1/assessments/{assessment_id}/exports", status_code=201)
    def export(assessment_id: str, body: ExportBody, request: Request) -> dict[str, Any]:
        res = export_reports(
            engine,
            _id(assessment_id, "asm"),
            _owner(request),
            formats=tuple(dict.fromkeys(body.formats)),
            profile=body.profile,
            extra_redactions=tuple(body.redact),
        )
        res["directory"] = "the assessment's private evidence directory (local only; never uploaded)"
        return res

    @app.get("/api/v1/assessments/{assessment_id}/verify")
    def verify(assessment_id: str) -> dict[str, Any]:
        return verify_assessment(engine, _id(assessment_id, "asm"))

    # ------------------------------------------------------------------------------------------ gate
    @app.get("/api/v1/assessments/{assessment_id}/gate")
    def gate(assessment_id: str) -> dict[str, Any]:
        aid = _id(assessment_id, "asm")
        conn = engine.conn()
        try:
            f = collect_findings(conn, aid)
            c = collect_controls(conn, CatalogStore(engine.layout.state_dir), aid)
            result = gov.evaluate_release(conn, aid, policy(), f, c)
            return {"gate": result.model_dump(mode="json"), "recorded": gov.list_decisions(conn, aid)}
        finally:
            conn.close()

    @app.post("/api/v1/assessments/{assessment_id}/gate/decisions", status_code=201)
    def record(assessment_id: str, body: DecisionRecordBody, request: Request) -> dict[str, Any]:
        aid = _id(assessment_id, "asm")
        owner = _owner(request)
        conn = engine.conn()
        try:
            f = collect_findings(conn, aid)
            c = collect_controls(conn, CatalogStore(engine.layout.state_dir), aid)
            result = gov.evaluate_release(conn, aid, policy(), f, c)
            expected = f"RECORD {result.decision.value}"
            if body.confirm != expected:
                raise ValidationFailed(f'type "{expected}" to record this decision', code="confirmation_required")
            return gov.record_decision(conn, owner, result, aid)
        finally:
            conn.close()

    # ------------------------------------------------------------------------------------------ dispositions
    @app.post("/api/v1/assessments/{assessment_id}/findings/disposition")
    def disposition(assessment_id: str, body: DispositionBody, request: Request) -> dict[str, Any]:
        owner = _owner(request)
        conn = engine.conn()
        try:
            return gov.set_disposition(conn, owner, _id(assessment_id, "asm"), body.ref, body.disposition, body.reason)
        finally:
            conn.close()

    # ------------------------------------------------------------------------------------------ risk
    @app.get("/api/v1/risk-acceptances")
    def acceptances(target: Annotated[str | None, Query(max_length=64)] = None) -> dict[str, Any]:
        conn = engine.conn()
        try:
            return {
                "acceptances": gov.list_acceptances(conn, target_id=target),
                "policy": policy().model_dump(mode="json"),
            }
        finally:
            conn.close()

    @app.post("/api/v1/assessments/{assessment_id}/risk-acceptances", status_code=201)
    def accept(assessment_id: str, body: AcceptBody, request: Request) -> dict[str, Any]:
        owner = _owner(request)
        if body.confirm != "ACCEPT":
            raise ValidationFailed('type "ACCEPT" to record a risk acceptance', code="confirmation_required")
        aid = _id(assessment_id, "asm")
        conn = engine.conn()
        try:
            controls = collect_controls(conn, CatalogStore(engine.layout.state_dir), aid)
            states = {r["ref"]: r["state"] for m in controls["catalogs"] for r in m.get("rows", [])}
            states |= {c["ref"]: c["state"] for c in controls["checks"]}
            return gov.accept_risk(
                conn,
                owner,
                aid,
                refs=body.refs,
                owner_identity=engine.config.governance.owner_identity,
                justification=body.justification,
                compensating_controls=body.compensating_controls,
                residual_risk=body.residual_risk,
                expires_at=body.expires_at,
                review_by=body.review_by,
                policy=policy(),
                control_refs=states,
            )
        finally:
            conn.close()

    @app.post("/api/v1/risk-acceptances/{acceptance_id}/revoke")
    def revoke(acceptance_id: str, body: ReasonBody, request: Request) -> dict[str, Any]:
        owner = _owner(request)
        conn = engine.conn()
        try:
            return gov.revoke_acceptance(conn, owner, _id(acceptance_id, "rsk"), body.reason)
        finally:
            conn.close()

    @app.post("/api/v1/risk-acceptances/{acceptance_id}/review")
    def review(acceptance_id: str, body: NoteBody, request: Request) -> dict[str, Any]:
        owner = _owner(request)
        conn = engine.conn()
        try:
            return gov.review_acceptance(conn, owner, _id(acceptance_id, "rsk"), body.note)
        finally:
            conn.close()

    # ------------------------------------------------------------------------------------------ remediation
    @app.get("/api/v1/remediation")
    def remediation(target: Annotated[str | None, Query(max_length=64)] = None) -> dict[str, Any]:
        conn = engine.conn()
        try:
            return {"remediation": gov.list_remediation(conn, target_id=target)}
        finally:
            conn.close()

    @app.post("/api/v1/remediation/{remediation_id}/verify")
    def verify_fix(remediation_id: str, body: VerifyFixBody, request: Request) -> dict[str, Any]:
        owner = _owner(request)
        conn = engine.conn()
        try:
            return gov.verify_remediation(conn, owner, _id(remediation_id, "rem"), _id(body.assessment, "asm"))
        finally:
            conn.close()

    @app.get("/api/v1/governance/audit")
    def governance_audit(assessment: Annotated[str | None, Query(max_length=64)] = None) -> dict[str, Any]:
        conn = engine.conn()
        try:
            aid = _id(assessment, "asm") if assessment else None
            return {"entries": gov.audit_entries(conn, assessment_id=aid), "chain": gov.verify_audit(conn)}
        finally:
            conn.close()

    # ------------------------------------------------------------------------------------------ settings
    @app.put("/api/v1/settings")
    def update_settings(body: SettingsBody, request: Request) -> dict[str, Any]:
        """Validated changes to the owner-editable subset. Provider enablement, budgets, billing, network,
        registration roots and the release policy file stay CLI/config-file only (never from the browser)."""
        owner = _owner(request)
        path = engine.layout.config_file
        current = yaml.safe_load(path.read_text("utf-8")) if path.exists() else {}
        data: dict[str, Any] = dict(current or {})
        changes: dict[str, Any] = {}
        if body.ai_routes is not None:
            ai = dict(data.get("ai") or {})
            routes = dict(ai.get("routes") or {})
            for role, r in body.ai_routes.items():
                routes[role] = r.model_dump()
            ai["routes"] = routes
            data["ai"] = ai
            changes["ai.routes"] = sorted(body.ai_routes)
        conc = dict(data.get("concurrency") or {})
        for key in ("max_concurrent_assessments", "max_deep_assessments"):
            v = getattr(body, key)
            if v is not None:
                conc[key] = v
                changes[f"concurrency.{key}"] = v
        if conc:
            data["concurrency"] = conc
        if body.keep_awake is not None:
            data["runtime"] = {**(data.get("runtime") or {}), "keep_awake": body.keep_awake}
            changes["runtime.keep_awake"] = body.keep_awake
        if body.owner_identity is not None:
            data["governance"] = {**(data.get("governance") or {}), "owner_identity": body.owner_identity}
            changes["governance.owner_identity"] = body.owner_identity
        if not changes:
            raise ValidationFailed("no supported setting was changed")
        new = parse_config(data)  # full validation, unknown keys refused
        if set(new.ai.enabled_providers) != set(engine.config.ai.enabled_providers) or (
            new.ai.budget != engine.config.ai.budget
        ):
            raise AuthorizationDenied("provider enablement and budgets are changed only in the configuration file")
        atomic_write_private(
            path, yaml.safe_dump(new.model_dump(mode="json", exclude_defaults=True), sort_keys=True).encode()
        )
        engine.config = new
        conn = engine.conn()
        try:
            with write_tx(conn):
                repo.append_event(conn, None, "settings", {"actor": str(owner), "changes": changes})
                if "governance.owner_identity" in changes:
                    gov.append_audit(
                        conn, owner, "settings.owner_identity", "governance", {"owner_identity": body.owner_identity}
                    )
        finally:
            conn.close()
        disabled = {role: r.provider for role, r in new.ai.routes.items() if r.provider not in new.ai.enabled_providers}
        return {
            "saved": changes,
            "routes_with_disabled_provider": disabled,
            "note": "Routes to a disabled provider are recorded preferences only; no inference runs until the owner "
            "enables the provider with a recorded authorization (configuration file).",
        }

    # ------------------------------------------------------------------------------------------ groups and start
    @app.post("/api/v1/assessment-groups", status_code=201)
    def create_group(body: GroupBody, request: Request) -> JSONResponse:
        names = [t.target for t in body.targets]
        if len(set(names)) != len(names):
            raise ValidationFailed("each target may appear once in a group")
        if sum(1 for t in body.targets if t.role == "primary") != 1:
            raise ValidationFailed("exactly one target must have the primary role")
        group = repo.new_id("grp")
        members = []
        for t in body.targets:
            row, _ = controller.create_assessment(
                engine,
                t.target,
                body.depth,
                simulate=body.mode == "simulate",
                static=body.mode == "static",
                actor=actor(request),
                capabilities=body.capabilities,
                catalogs=[CatalogSelection(c) for c in body.catalogs or ()],
                applicability_profile=body.applicability_profile,
                group_id=group,
                role=t.role,
                idempotency_key=f"{group}:{t.target}"[:128],
            )
            started = "started"
            try:
                controller.start_assessment(engine, row["id"], actor=actor(request))
            except Conflict as exc:
                started = f"created, not started: {exc.message}"
            members.append({"assessment_id": row["id"], "target": t.target, "role": t.role, "start": started})
        return JSONResponse({"group_id": group, "members": members}, status_code=201)

    @app.post("/api/v1/assessments/{assessment_id}/start")
    def start(assessment_id: str, request: Request) -> dict[str, Any]:
        aid = _id(assessment_id, "asm")
        controller.start_assessment(engine, aid, actor=actor(request))
        return controller.get_status(engine, aid, reconcile_first=False)

    @app.get("/api/v1/assessment-groups/{group_id}")
    def group(group_id: str) -> dict[str, Any]:
        gid = _id(group_id, "grp")
        conn = engine.conn()
        try:
            rows = conn.execute(
                "SELECT s.assessment_id, s.role, s.capabilities_json, a.state, a.mode, t.name AS target FROM"
                " assessment_selections s JOIN assessments a ON a.id=s.assessment_id JOIN targets t ON t.id=a.target_id"
                " WHERE s.group_id=? ORDER BY s.role, t.name",
                (gid,),
            ).fetchall()
        finally:
            conn.close()
        return {
            "group_id": gid,
            "members": [
                {
                    **{k: r[k] for k in ("assessment_id", "role", "state", "mode", "target")},
                    "capabilities": json.loads(r["capabilities_json"]) if r["capabilities_json"] else None,
                }
                for r in rows
            ],
        }

    # ------------------------------------------------------------------------------------------ scope (UI-18)
    @app.get("/api/v1/dynamic/sessions/{session_id}/scope")
    def scope(session_id: str) -> dict[str, Any]:
        from datetime import UTC, datetime

        from safe_framework.reporting.build import _manifest_summary

        if not re.fullmatch(r"dyn_[0-9a-zA-Z]{6,40}", session_id):
            raise ValidationFailed("invalid identifier")
        conn = engine.conn()
        try:
            r = conn.execute(
                "SELECT selected_policy, manifest_json, runtime_spec_json FROM dynamic_sessions WHERE id=?",
                (session_id,),
            ).fetchone()
        finally:
            conn.close()
        if r is None:
            raise ValidationFailed("unknown dynamic session")
        m = json.loads(r["manifest_json"] or "{}")
        spec = json.loads(r["runtime_spec_json"] or "{}")
        summary = _manifest_summary(m)
        order = ["P1", "P2", "P3", "P4", "P5"]
        env_class = spec.get("environment_class")
        ceilings = [e.get("policy_ceiling") for e in summary["environments"] if e.get("policy_ceiling")]
        ceiling = min(ceilings, key=order.index) if ceilings else "P2"
        if env_class == "production":
            ceiling = min(ceiling, "P2", key=order.index)
        effective = min(r["selected_policy"], ceiling, key=order.index)
        valid_until = m.get("valid_until")
        remaining = None
        if valid_until:
            try:
                remaining = int(
                    (datetime.fromisoformat(valid_until.replace("Z", "+00:00")) - datetime.now(UTC)).total_seconds()
                )
            except ValueError:
                remaining = None
        return {
            "session_id": session_id,
            "selected_policy": r["selected_policy"],
            "ceiling": ceiling,
            "effective_policy": effective,
            "environment_class": env_class,
            "production_restricted": env_class == "production",
            "manifest": summary,
            "manifest_seconds_remaining": remaining,
            "p5_rules": summary["p5_rules"],
            "p5_note": "P5 actions run only inside a rule's environment, targets, technique classes, action budget and "
            "window; destructive technique classes are never offered in v1. The engine enforces these limits.",
        }
