"""``safe report``, ``safe verify``, ``safe gate``, ``safe risk``, ``safe remediation`` and dispositions (M7).

Every governance write here is made by the owner at the terminal (``OwnerActor("cli")``). Nothing in this
module reads model output.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

import typer

from safe_framework.cli.common import engine, handle, out
from safe_framework.errors import ExitCode, IntegrityViolation
from safe_framework.governance import store as gov
from safe_framework.governance.model import DEFAULT_POLICY
from safe_framework.reporting.build import build_report
from safe_framework.reporting.collect import collect_controls, collect_findings
from safe_framework.reporting.export import export_reports, verify_assessment
from safe_framework.reporting.render import FORMATS
from safe_framework.standards.store import CatalogStore

OWNER = gov.OwnerActor("cli")
gate_app = typer.Typer(
    no_args_is_help=True, help="Release gate: deterministic decisions under a versioned policy (M7)."
)
risk_app = typer.Typer(no_args_is_help=True, help="Auditable risk acceptance (owner only; M7).")
remediation_app = typer.Typer(no_args_is_help=True, help="Remediation tracking and verification (M7).")


def report(
    assessment_id: Annotated[str, typer.Argument()],
    formats: Annotated[str, typer.Option("--format", help=f"comma-separated: {','.join(FORMATS)} or all")] = "all",
    profile: Annotated[str, typer.Option("--profile", help="private (default, local only) or shareable")] = "private",
    out_dir: Annotated[
        Path | None, typer.Option("--out", help="new or empty directory (default: assessment dir)")
    ] = None,
    redact_terms: Annotated[list[str] | None, typer.Option("--redact", help="extra term to redact (shareable)")] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Export the assessment report (JSON, SARIF 2.1.0, Markdown, HTML, CSV). Local only; never uploaded."""

    @handle
    def run(as_json: bool = False) -> None:
        fmts = FORMATS if formats == "all" else tuple(x.strip() for x in formats.split(",") if x.strip())
        res = export_reports(
            engine(),
            assessment_id,
            OWNER,
            formats=fmts,
            profile=profile,  # type: ignore[arg-type]
            out_dir=out_dir,
            extra_redactions=tuple(redact_terms or ()),
        )

        def human(d: dict[str, Any]) -> None:
            typer.echo(f"{d['profile']} report {d['export_id']} written to {d['directory']}")
            for name, sha in sorted(d["files"].items()):
                typer.echo(f"  {name}  sha256 {sha}")
            if d["profile"] == "private":
                typer.echo("Private report: keep it local. Use --profile shareable for a redacted copy.")

        out(res, as_json, human)

    run(as_json=as_json)


def verify(
    assessment_id: Annotated[str, typer.Argument()], as_json: Annotated[bool, typer.Option("--json")] = False
) -> None:
    """Re-hash evidence, recorded report exports and the governance audit chain (tamper detection)."""

    @handle
    def run(as_json: bool = False) -> None:
        res = verify_assessment(engine(), assessment_id)

        def human(d: dict[str, Any]) -> None:
            c = d["checked"]
            typer.echo(
                f"evidence files {c['evidence']}, exports {c['exports']}, audit entries {d['audit_chain']['entries']}"
                f" (head {d['audit_chain']['head_sha256'][:16]})"
            )
            for p in d["problems"]:
                typer.echo(f"PROBLEM {p}")
            typer.echo("VERIFIED" if d["ok"] else "TAMPERING OR CORRUPTION DETECTED")

        out(res, as_json, human)
        if not res["ok"]:
            raise typer.Exit(int(IntegrityViolation.exit_code))

    run(as_json=as_json)


@gate_app.command("evaluate")
def gate_evaluate(
    assessment_id: Annotated[str, typer.Argument()],
    record: Annotated[bool, typer.Option("--record", help="record this decision as the owner's (audited)")] = False,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Evaluate the release gate (GO / CONDITIONAL GO / NO-GO / INSUFFICIENT EVIDENCE / NOT_ASSESSED)."""

    @handle
    def run(as_json: bool = False) -> None:
        eng = engine()
        policy = gov.load_release_policy(eng.config.governance.release_policy_file)
        conn = eng.conn()
        try:
            findings = collect_findings(conn, assessment_id)
            controls = collect_controls(conn, CatalogStore(eng.layout.state_dir), assessment_id)
            result = gov.evaluate_release(conn, assessment_id, policy, findings, controls)
            recorded = gov.record_decision(conn, OWNER, result, assessment_id) if record else None
        finally:
            conn.close()
        doc = {"gate": result.model_dump(mode="json"), "recorded": recorded}

        def human(d: dict[str, Any]) -> None:
            g = d["gate"]
            typer.echo(f"{g['decision']}  (policy {g['policy_id']} {g['policy_version']})")
            for r in g["reasons"]:
                typer.echo(f"  [{r['level']}] {r['message']} ({len(r['refs'])} ref(s))")
            typer.echo(g["statement"])
            if d["recorded"]:
                typer.echo(f"recorded as {d['recorded']['id']} (audit entry {d['recorded']['audit_seq']})")

        out(doc, as_json, human)

    run(as_json=as_json)


@gate_app.command("policy")
def gate_policy(
    validate: Annotated[Path | None, typer.Option("--validate", help="validate an owner policy file")] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Show the effective release policy (or validate a policy file)."""

    @handle
    def run(as_json: bool = False) -> None:
        if validate is not None:
            policy = gov.load_release_policy(str(validate.expanduser().resolve()))
        else:
            policy = gov.load_release_policy(engine().config.governance.release_policy_file)
        doc = {
            **policy.model_dump(mode="json"),
            "sha256": policy.sha256(),
            "is_default": policy == DEFAULT_POLICY,
        }
        out(doc, as_json)

    run(as_json=as_json)


def disposition(
    assessment_id: Annotated[str, typer.Argument()],
    ref: Annotated[str, typer.Argument(help="finding reference, e.g. static:<fingerprint>")],
    value: Annotated[str, typer.Argument(help="false_positive, fix_claimed or reopened")],
    reason: Annotated[str, typer.Option("--reason", help="required justification")],
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Record an operator disposition (history is kept in the audit chain; fixes are verified only by re-test)."""

    @handle
    def run(as_json: bool = False) -> None:
        conn = engine().conn()
        try:
            res = gov.set_disposition(conn, OWNER, assessment_id, ref, value, reason)
        finally:
            conn.close()
        out(res, as_json)

    run(as_json=as_json)


@risk_app.command("accept")
def risk_accept(
    assessment_id: Annotated[str, typer.Argument()],
    refs: Annotated[list[str], typer.Option("--ref", help="finding or failed-control reference (repeatable)")],
    justification: Annotated[str, typer.Option("--justification")],
    compensating: Annotated[
        list[str], typer.Option("--compensating", help='compensating control (repeatable; "none")')
    ],
    residual: Annotated[str, typer.Option("--residual-risk")],
    expires: Annotated[str, typer.Option("--expires", help="ISO-8601 with zone, e.g. 2027-03-01T00:00:00Z")],
    review_by: Annotated[str, typer.Option("--review-by", help="ISO-8601 with zone, before the expiry")],
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Accept a risk for this exact target version. Never changes a finding or a control result."""

    @handle
    def run(as_json: bool = False) -> None:
        eng = engine()
        policy = gov.load_release_policy(eng.config.governance.release_policy_file)
        conn = eng.conn()
        try:
            controls = collect_controls(conn, CatalogStore(eng.layout.state_dir), assessment_id)
            states = {r["ref"]: r["state"] for m in controls["catalogs"] for r in m.get("rows", [])}
            states |= {c["ref"]: c["state"] for c in controls["checks"]}
            res = gov.accept_risk(
                conn,
                OWNER,
                assessment_id,
                refs=refs,
                owner_identity=eng.config.governance.owner_identity,
                justification=justification,
                compensating_controls=compensating,
                residual_risk=residual,
                expires_at=expires,
                review_by=review_by,
                policy=policy,
                control_refs=states,
            )
        finally:
            conn.close()
        out(res, as_json)

    run(as_json=as_json)


@risk_app.command("list")
def risk_list(
    target: Annotated[str | None, typer.Option("--target", help="target id")] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Risk acceptances with their effective state (active, expired, revoked) and review status."""

    @handle
    def run(as_json: bool = False) -> None:
        conn = engine().conn()
        try:
            rows = gov.list_acceptances(conn, target_id=target)
        finally:
            conn.close()

        def human(d: list[dict[str, Any]]) -> None:
            for x in d:
                flag = " REVIEW OVERDUE" if x["review_overdue"] else ""
                typer.echo(
                    f"{x['id']} {x['effective_state']:8} expires {x['expires_at']} refs {','.join(x['refs'])}{flag}"
                )
            typer.echo(f"{len(d)} acceptance(s)")

        out(rows, as_json, human)

    run(as_json=as_json)


@risk_app.command("revoke")
def risk_revoke(
    acceptance_id: Annotated[str, typer.Argument()],
    reason: Annotated[str, typer.Option("--reason")],
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Revoke an acceptance (it stops qualifying immediately; the record stays)."""

    @handle
    def run(as_json: bool = False) -> None:
        conn = engine().conn()
        try:
            res = gov.revoke_acceptance(conn, OWNER, acceptance_id, reason)
        finally:
            conn.close()
        out(res, as_json)

    run(as_json=as_json)


@risk_app.command("review")
def risk_review(
    acceptance_id: Annotated[str, typer.Argument()],
    note: Annotated[str, typer.Option("--note")],
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Record a periodic review (never extends the expiry)."""

    @handle
    def run(as_json: bool = False) -> None:
        conn = engine().conn()
        try:
            res = gov.review_acceptance(conn, OWNER, acceptance_id, note)
        finally:
            conn.close()
        out(res, as_json)

    run(as_json=as_json)


@remediation_app.command("list")
def remediation_list(
    target: Annotated[str | None, typer.Option("--target")] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Claimed fixes and their verification history."""

    @handle
    def run(as_json: bool = False) -> None:
        conn = engine().conn()
        try:
            rows = gov.list_remediation(conn, target_id=target)
        finally:
            conn.close()
        out(rows, as_json)

    run(as_json=as_json)


@remediation_app.command("verify")
def remediation_verify(
    remediation_id: Annotated[str, typer.Argument()],
    with_assessment: Annotated[str, typer.Option("--with", help="the later re-assessment of the fixed version")],
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Verify a claimed fix against a later re-assessment (fixed_verified only with passing evidence)."""

    @handle
    def run(as_json: bool = False) -> None:
        conn = engine().conn()
        try:
            res = gov.verify_remediation(conn, OWNER, remediation_id, with_assessment)
        finally:
            conn.close()
        out(res, as_json)
        if res["result"] != "fixed_verified":
            raise typer.Exit(int(ExitCode.ASSESSMENT_UNSUCCESSFUL))

    run(as_json=as_json)


def report_preview(assessment_id: str, profile: str = "private") -> dict[str, Any]:
    """In-memory report document (used by tests and the console)."""
    return build_report(engine(), assessment_id, profile=profile)  # type: ignore[arg-type]
