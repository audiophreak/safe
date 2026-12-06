"""``safe ai`` — AI assessment sessions, disclosure policies, manual workflow and usage ledger (M4).

Real inference is disabled by default: ``fake`` (offline, simulated) and ``manual`` (owner-operated
Claude Code) work out of the box; ``claude_code`` and ``anthropic_api`` need provider enablement
and a recorded owner authorization in the configuration, and metered spending defaults to USD 0.
"""

from __future__ import annotations

import signal
from typing import Annotated, Any

import typer

from safe_framework.adapters.base import CancelToken
from safe_framework.ai import billing
from safe_framework.ai import session as ai_session
from safe_framework.ai.disclosure import TargetAIPolicy, get_policy, set_policy
from safe_framework.ai.findings import list_ai_findings
from safe_framework.ai.providers import build_provider
from safe_framework.cli.billing_cmd import billing_app
from safe_framework.cli.common import engine, handle, out
from safe_framework.errors import ValidationFailed
from safe_framework.policy.targets import get_target

ai_app = typer.Typer(no_args_is_help=True, help="AI assessment sessions: providers, disclosure, ledger.")
policy_app = typer.Typer(no_args_is_help=True, help="Per-target AI disclosure policy.")
ai_app.add_typer(policy_app, name="policy")
ai_app.add_typer(billing_app, name="billing")
JsonOpt = Annotated[bool, typer.Option("--json", help="Machine-readable JSON output on stdout.")]
RouteOpt = Annotated[
    list[str] | None,
    typer.Option("--route", help="Override a role: ROLE=PROVIDER:MODEL:EFFORT (repeatable)."),
]


def _print_session(d: dict[str, Any]) -> None:
    typer.echo(f"AI session {d['session_id']}  {d['state']}  [{d['label']}]")
    if d.get("state_reason"):
        typer.echo(f"  reason: {d['state_reason']}")
    for ph, r in d["routes"].items():
        typer.echo(f"  {ph:13} {r['role']:17} {r['provider']}:{r['model']}:{r['effort']}")
    typer.echo(f"  manifest sha256: {d['manifest_sha256']} (approved: {d['approved_manifest_sha256'] or 'no'})")
    for u in d["work_units"]:
        typer.echo(f"  unit {u['unit_key']:9} {u['phase']:13} {u['state']:9} {u['error'] or ''}")
    if d["findings_by_status"]:
        typer.echo("  findings: " + ", ".join(f"{k}={v}" for k, v in sorted(d["findings_by_status"].items())))
    for lim in d["limitations"]:
        typer.echo(f"  limitation: {lim}")


@policy_app.command("show")
@handle
def policy_show(target: Annotated[str, typer.Argument(help="Target name or ID.")], as_json: JsonOpt = False) -> None:
    """Show a target's AI disclosure policy (default: disabled)."""
    eng = engine()
    conn = eng.conn()
    try:
        p = get_policy(conn, get_target(conn, target).id)
    finally:
        conn.close()
    out({"target": target, **p.model_dump(mode="json"), "policy_sha256": p.sha256}, as_json)


@policy_app.command("set")
@handle
def policy_set(
    target: Annotated[str, typer.Argument(help="Target name or ID.")],
    mode: Annotated[
        str, typer.Option("--mode", help="disabled | public_code | authorized_private_code | redacted_evidence_only")
    ],
    retention: Annotated[str, typer.Option("--retention", help="standard | zero_data_retention")] = "standard",
    prohibit: Annotated[
        list[str] | None,
        typer.Option(
            "--prohibit", help="personal_data | data_files | infrastructure_configuration (credentials always)"
        ),
    ] = None,
    exclude: Annotated[list[str] | None, typer.Option("--exclude", help="Path glob to exclude (repeatable).")] = None,
    authorized_by: Annotated[str | None, typer.Option("--authorized-by")] = None,
    authorized_at: Annotated[str | None, typer.Option("--authorized-at")] = None,
    note: Annotated[str | None, typer.Option("--note")] = None,
    as_json: JsonOpt = False,
) -> None:
    """Set what may be disclosed to AI providers for a target (owner decision; recorded as a security event)."""
    try:
        policy = TargetAIPolicy.model_validate(
            {
                "mode": mode,
                "retention": retention,
                "prohibited": ["credentials", *(prohibit or [])],
                "exclude_paths": exclude or [],
                "authorized_by": authorized_by,
                "authorized_at": authorized_at,
                "note": note,
            }
        )
    except Exception as exc:
        raise ValidationFailed(f"invalid policy: {exc}") from exc
    eng = engine()
    conn = eng.conn()
    try:
        set_policy(conn, get_target(conn, target).id, policy, actor="cli")
    finally:
        conn.close()
    out({"target": target, **policy.model_dump(mode="json"), "policy_sha256": policy.sha256}, as_json)


@ai_app.command("replan")
@handle
def replan(
    session_id: Annotated[str, typer.Argument(help="AI session ID.")],
    units: Annotated[list[str], typer.Option("--unit", help="Work unit to re-plan (repeatable).")],
    no_split: Annotated[bool, typer.Option("--no-split", help="Re-run review units whole instead of halving.")] = False,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Owner recovery for failed, refused, truncated (invalid) or skipped units: split or re-run them under a NEW
    disclosure manifest. Nothing is sent until you approve it (and, for included credits, re-authorize it)."""
    st = ai_session.replan_session(engine(), session_id, units, split=not no_split)
    out(st, as_json, lambda d: typer.echo(f"{d['session_id']}: {d['state']} — {d['state_reason']}"))


@ai_app.command("coverage")
@handle
def coverage(
    session_id: Annotated[str, typer.Argument(help="AI session ID.")],
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Which files the AI review saw and which it did not, with the reason (excluded, failed, refused, denied)."""
    data = ai_session.session_coverage(engine(), session_id)

    def human(d: dict[str, Any]) -> None:
        typer.echo(f"reviewed {d['files_reviewed']} of {d['files_in_review_plan']} planned files")
        for f in d["files_not_fully_reviewed"]:
            typer.echo(f"  NOT reviewed: {f['path']}: {'; '.join(f['reasons'])}")
        if d["excluded_from_ai_context"]:
            typer.echo(f"  {len(d['excluded_from_ai_context'])} paths excluded from the AI context (see the manifest)")

    out(data, as_json, human)


@ai_app.command("compare")
@handle
def compare(
    session_a: Annotated[str, typer.Argument(help="First AI session ID.")],
    session_b: Annotated[str, typer.Argument(help="Second AI session ID.")],
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Normalize and match two sessions' AI findings (weakness family, path, nearby lines). Informational only: an
    unmatched AI finding is neither a fix nor a regression."""
    from safe_framework.ai.normalize import diff_sessions

    eng = engine()
    conn = eng.conn()
    try:
        a = list_ai_findings(conn, session_a)
        b = list_ai_findings(conn, session_b)
    finally:
        conn.close()
    supported = ("source_supported", "model_corroborated", "ai_suspected")
    d = diff_sessions([f for f in a if f["status"] in supported], [f for f in b if f["status"] in supported])

    def human(x: dict[str, Any]) -> None:
        typer.echo(f"matched {len(x['matched'])}, only in A {len(x['only_in_a'])}, only in B {len(x['only_in_b'])}")
        typer.echo(x["note"])

    out(d, as_json, human)


@ai_app.command("providers")
@handle
def providers(as_json: JsonOpt = False) -> None:
    """Provider availability and authorization. Never runs a model or contacts a service."""
    eng = engine()
    ai = eng.config.ai
    rows = []
    conn = eng.conn()
    try:
        for pid in ("fake", "manual", "claude_code", "anthropic_api"):
            st = build_provider(pid, ai, workdir=eng.layout.run_dir).status()
            rec = ai.billing.get(pid)
            rows.append(
                {
                    **st,
                    "enabled": pid in ai.enabled_providers,
                    "billing_class": billing.billing_class(ai, pid),
                    "inference_authorized": bool(rec and rec.inference_authorized)
                    if pid in billing.SAFE_INITIATED
                    else None,
                    "billing_state": billing.authorization_status(conn, ai, pid),
                }
            )
    finally:
        conn.close()
    data = {
        "providers": rows,
        "routes": {k: v.model_dump() for k, v in ai.routes.items()},
        "budget": ai.budget.model_dump(mode="json"),
        "enforcement_note": billing.ENFORCEMENT_NOTE,
    }

    def human(d: dict[str, Any]) -> None:
        for p in d["providers"]:
            auth = p["billing_state"]
            typer.echo(
                f"{p['provider']:14} enabled={p['enabled']!s:5} available={p['available']!s:5} "
                f"billing={p['billing_class']:13} billing_state={auth['state']} ({auth['detail']}); {p['reason']}"
            )
        for role, r in d["routes"].items():
            typer.echo(f"route {role:18} {r['provider']}:{r['model']}:{r['effort']}")
        typer.echo(f"metered authorization USD {d['budget']['metered_authorization_usd']} — {d['enforcement_note']}")

    out(data, as_json, human)


@ai_app.command("start")
@handle
def start(
    assessment: Annotated[str, typer.Argument(help="Completed static assessment ID.")],
    provider: Annotated[
        str | None,
        typer.Option("--provider", help="fake | manual | claude_code | anthropic_api (overrides every role)"),
    ] = None,
    depth: Annotated[str | None, typer.Option("--depth", help="standard | deep (default: the assessment's)")] = None,
    route: RouteOpt = None,
    as_json: JsonOpt = False,
) -> None:
    """Build the context and disclosure manifest for an AI session (nothing is sent)."""
    st = ai_session.start_session(engine(), assessment, provider=provider, depth=depth, routes=route or ())
    out(st, as_json, _print_session)


@ai_app.command("manifest")
@handle
def manifest(session: Annotated[str, typer.Argument()], as_json: JsonOpt = False) -> None:
    """Exactly what the session may transmit (chunks, exclusions, redactions, routes, estimate)."""
    doc = ai_session.manifest_document(engine(), session)

    def human(d: dict[str, Any]) -> None:
        c = d["context"]
        typer.echo(f"manifest sha256 {d['manifest_sha256']}  providers {', '.join(d['providers'])}")
        typer.echo(
            f"  files {c['totals']['files']}, chunks {c['totals']['chunks']}, bytes {c['totals']['bytes']}, "
            f"~{c['totals']['est_tokens']} tokens, redactions {c['totals']['redactions']}"
        )
        for e in c["excluded"]:
            typer.echo(f"  excluded {e['path']}: {e['reason']}")
        for ch in c["chunks"]:
            typer.echo(
                f"  {ch['chunk_id']} {ch['path']}:{ch['start_line']}-{ch['end_line']} sha256 {ch['sha256'][:12]}"
            )
        typer.echo(
            f"  estimated cost upper bound (before challenge): USD "
            f"{d['estimated_cost_usd_upper_bound_before_challenge']} — {d['billing_note']}"
        )

    out(doc, as_json, human)


@ai_app.command("approve")
@handle
def approve(
    session: Annotated[str, typer.Argument()],
    manifest_sha256: Annotated[str, typer.Option("--manifest-sha256", help="Hash shown by `safe ai manifest`.")],
    as_json: JsonOpt = False,
) -> None:
    """Approve the disclosure manifest (binds approval to its exact hash)."""
    out(ai_session.approve_session(engine(), session, manifest_sha256, actor="cli"), as_json, _print_session)


@ai_app.command("run")
@handle
def run(session: Annotated[str, typer.Argument()], as_json: JsonOpt = False) -> None:
    """Run automatic units in the foreground (Ctrl-C cancels; the checkpoint is kept)."""
    cancel = CancelToken()
    old = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    for s in old:
        signal.signal(s, lambda *_: cancel.cancel("interrupted by signal"))
    try:
        st = ai_session.run_session(engine(), session, cancel=cancel)
    finally:
        for s, h in old.items():
            signal.signal(s, h)
    out(st, as_json, _print_session)


@ai_app.command("export")
@handle
def export(session: Annotated[str, typer.Argument()], as_json: JsonOpt = False) -> None:
    """Export ready manual units as a request bundle for your own Claude Code session."""
    res = ai_session.export_bundle(engine(), session, actor="cli")

    def human(d: dict[str, Any]) -> None:
        typer.echo(f"bundle: {d['bundle_path']}\nsha256: {d['bundle_sha256']}\nnonce:  {d['bundle_nonce']}")
        for r in d["requests"]:
            typer.echo(f"  {r['request_id']} {r['unit_key']:9} {r['phase']:13} {r['requested_model']} ({r['effort']})")
        typer.echo(d["instructions"])

    out(res, as_json, human)


@ai_app.command("import")
@handle
def import_cmd(
    session: Annotated[str, typer.Argument()],
    result_file: Annotated[str, typer.Argument(help="safe.ai.manual-result.v1 JSON file.")],
    as_json: JsonOpt = False,
) -> None:
    """Import manual results (validated; provenance recorded as operator-declared)."""
    res = ai_session.import_results(engine(), session, result_file, actor="cli")

    def human(d: dict[str, Any]) -> None:
        typer.echo(f"{d['result']}: {d['accepted']} accepted, {d['invalid']} invalid")
        _print_session(d["status"])

    out(res, as_json, human)


@ai_app.command("status")
@handle
def status(session: Annotated[str, typer.Argument()], as_json: JsonOpt = False) -> None:
    out(ai_session.session_status(engine(), session), as_json, _print_session)


@ai_app.command("list")
@handle
def list_cmd(assessment: Annotated[str | None, typer.Argument()] = None, as_json: JsonOpt = False) -> None:
    rows = ai_session.list_sessions(engine(), assessment)

    def human(d: dict[str, Any]) -> None:
        for s in d["sessions"]:
            sim = "  [simulated]" if s["simulated"] else ""
            typer.echo(f"{s['id']}  {s['state']:26} {s['depth']:8} {s['provider']:13} {s['assessment_id']}{sim}")

    out({"sessions": rows}, as_json, human)


@ai_app.command("stop")
@handle
def stop(session: Annotated[str, typer.Argument()], as_json: JsonOpt = False) -> None:
    out(ai_session.stop_session(engine(), session, actor="cli"), as_json, _print_session)


@ai_app.command("resume")
@handle
def resume(
    session: Annotated[str, typer.Argument()],
    route: RouteOpt = None,
    retry_failed: Annotated[bool, typer.Option("--retry-failed", help="Re-run failed/invalid/skipped units.")] = False,
    as_json: JsonOpt = False,
) -> None:
    """Resume after an owner decision; changed routes or context require re-approval."""
    st = ai_session.resume_session(engine(), session, routes=route or (), retry_failed=retry_failed, actor="cli")
    out(st, as_json, _print_session)


@ai_app.command("findings")
@handle
def findings(session: Annotated[str, typer.Argument()], as_json: JsonOpt = False) -> None:
    """AI findings with their engine-assigned status (suspected / source-supported / rejected)."""
    eng = engine()
    conn = eng.conn()
    try:
        rows = list_ai_findings(conn, session)
    finally:
        conn.close()

    def human(d: dict[str, Any]) -> None:
        for f in d["findings"]:
            sim = "  [simulated]" if f["simulated"] else ""
            typer.echo(
                f"{f['id']}  {f['status']:25} {f['severity']:8} {f['path']}:{f['start_line']}  {f['title']}{sim}"
            )

    out({"session_id": session, "findings": rows}, as_json, human)


@ai_app.command("ledger")
@handle
def ledger(session: Annotated[str | None, typer.Argument()] = None, as_json: JsonOpt = False) -> None:
    """Usage ledger: SAFE estimates and provider-reported usage (SAFE never sees verified billed amounts)."""
    eng = engine()
    conn = eng.conn()
    try:
        doc = billing.ledger_summary(conn, session_id=session)
    finally:
        conn.close()

    def human(d: dict[str, Any]) -> None:
        for k, v in d["by_billing_class"].items():
            typer.echo(
                f"{k:14} requests={v['requests']} estimate=USD {v['est_cost_usd']} "
                f"provider-reported=USD {v['provider_reported_cost_usd']} charged-estimate=USD "
                f"{v['charged_estimate_usd']}"
            )
        typer.echo("verified billed: none (SAFE has no billing-reconciliation source)")
        for n in d["notes"]:
            typer.echo(f"  note: {n}")

    out(doc, as_json, human)
