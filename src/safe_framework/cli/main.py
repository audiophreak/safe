"""``safe`` command-line interface (CLI-01/02).

Every command supports ``--json`` (one JSON document on stdout; diagnostics on stderr). Exit codes
are documented in docs/cli-reference.md. The CLI calls the same engine controller as the local API
(ARC-02); ``serve``/``shutdown``/``open`` manage the local service.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Annotated, Any

import typer

from safe_framework.cli.common import CTX, FINAL, JsonOpt, engine, handle, out
from safe_framework.cli.data_cmd import assessment_app, backup_app
from safe_framework.engine import controller
from safe_framework.engine.states import AssessmentState
from safe_framework.errors import (
    AuthorizationDenied,
    ExitCode,
    NotFound,
    PrerequisiteMissing,
    SafeError,
    ValidationFailed,
)
from safe_framework.redaction import redact_text
from safe_framework.standards.store import CatalogSelection
from safe_framework.version import __version__, version_info

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    help=(
        "SAFE — Security Assessment Framework for Everyone: locally hosted application security assessment with "
        "sandboxed deterministic scanners, standards catalogs, owner-approved AI sessions, dynamic testing of "
        "isolated replicas with per-action approvals, evidence-backed reports and a release gate."
    ),
)
target_app = typer.Typer(no_args_is_help=True, help="Register and manage authorized target repositories.")
app.add_typer(target_app, name="target")


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"safe {__version__}")
        raise typer.Exit(0)


@app.callback()
def main_callback(
    state_dir: Annotated[
        str | None, typer.Option("--state-dir", envvar="SAFE_STATE_DIR", help="Private state directory.")
    ] = None,
    evidence_dir: Annotated[
        str | None, typer.Option("--evidence-dir", envvar="SAFE_EVIDENCE_DIR", help="Private evidence directory.")
    ] = None,
    version: Annotated[
        bool, typer.Option("--version", callback=_version_callback, is_eager=True, help="Print the version and exit.")
    ] = False,
) -> None:
    os.umask(0o077)
    CTX.state_dir, CTX.evidence_dir = state_dir, evidence_dir


@app.command("version")
@handle
def version_cmd(as_json: JsonOpt = False) -> None:
    """Show version information."""
    info = version_info()
    out(info, as_json, lambda d: typer.echo("\n".join(f"{k}: {v}" for k, v in d.items())))


# ----------------------------------------------------------------------------- doctor / init


@app.command()
@handle
def doctor(as_json: JsonOpt = False) -> None:
    """Read-only environment and prerequisite check (exit 5 if a mandatory check fails)."""
    from safe_framework.cli.doctor import run_doctor

    report = run_doctor(CTX.state_dir, CTX.evidence_dir)

    def human(r: dict[str, Any]) -> None:
        for c in r["checks"]:
            typer.echo(f"[{c['status'].upper():4}] {c['name']}: {c['detail']}")
        typer.echo(f"overall: {r['overall']}")

    out(report, as_json, human)
    if report["overall"] == "fail":
        raise typer.Exit(int(ExitCode.PREREQUISITE))


@app.command()
@handle
def init(as_json: JsonOpt = False) -> None:
    """Create the private state/evidence directories, default configuration and database (repeatable)."""
    eng, report = controller.initialize(CTX.state_dir, CTX.evidence_dir)
    report = {**report, "state_dir": str(eng.layout.state_dir), "evidence_dir": str(eng.layout.evidence_dir)}

    def human(r: dict[str, Any]) -> None:
        typer.echo(f"state directory:    {r['state_dir']}")
        typer.echo(f"evidence directory: {r['evidence_dir']}")
        typer.echo("created: " + (", ".join(Path(p).name for p in r["created"]) or "nothing (already initialized)"))
        for w in r["warnings"]:
            typer.echo(f"warning: {w}", err=True)

    out(report, as_json, human)


# ----------------------------------------------------------------------------- targets


@target_app.command("add")
@handle
def target_add(
    path: Annotated[str, typer.Argument(help="Path to the root of a Git repository you are authorized to assess.")],
    name: Annotated[str, typer.Option("--name", help="Short unique name, e.g. example-app.")],
    attest: Annotated[bool, typer.Option("--attest", help="Attest that you are authorized to assess it.")] = False,
    ai_allowed: Annotated[bool, typer.Option("--ai-allowed", help="Permit AI phases to see its content.")] = False,
    kind: Annotated[
        str,
        typer.Option("--kind", help="source_repository | git_revision | artifact | container_image."),
    ] = "source_repository",
    ref: Annotated[str | None, typer.Option("--ref", help="git_revision: tag, branch or commit to pin.")] = None,
    image_ref: Annotated[
        str | None, typer.Option("--image-ref", help="container_image: tag inside the OCI image layout.")
    ] = None,
    as_json: JsonOpt = False,
) -> None:
    """Register an authorized target (read-only use: SAFE snapshots it before any analysis)."""
    from safe_framework.policy.targets import register_target

    eng = engine()
    conn = eng.conn()
    try:
        t = register_target(
            conn,
            eng.layout,
            path,
            name,
            attested=attest,
            ai_allowed=ai_allowed,
            kind=kind,
            ref=ref,
            image_ref=image_ref,
        )
    finally:
        conn.close()
    out(t.public_dict(), as_json, lambda d: typer.echo(f"registered {d['name']} ({d['id']})"))


@target_app.command("list")
@handle
def target_list(as_json: JsonOpt = False) -> None:
    """List registered targets."""
    from safe_framework.policy.targets import list_targets

    conn = engine().conn()
    try:
        data = [t.public_dict() for t in list_targets(conn)]
    finally:
        conn.close()
    out(
        {"targets": data},
        as_json,
        _print_targets,
    )


@target_app.command("show")
@handle
def target_show(ref: Annotated[str, typer.Argument(help="Target name or ID.")], as_json: JsonOpt = False) -> None:
    """Show one registered target."""
    from safe_framework.policy.targets import get_target

    conn = engine().conn()
    try:
        out(get_target(conn, ref).public_dict(), as_json)
    finally:
        conn.close()


@target_app.command("context")
@handle
def target_context_cmd(
    ref: Annotated[str, typer.Argument(help="Target name or ID.")],
    exposure: Annotated[
        str | None, typer.Option("--exposure", help="unspecified | local_only | adjacent | internet")
    ] = None,
    authentication: Annotated[
        str | None, typer.Option("--authentication", help="unspecified | none | required")
    ] = None,
    data_sensitivity: Annotated[
        str | None,
        typer.Option("--data-sensitivity", help="unspecified | public | internal | confidential | regulated"),
    ] = None,
    as_json: JsonOpt = False,
) -> None:
    """Declare (or show) how the target is deployed. Your statement, never inferred: it lowers contextual severities
    to what the declared deployment allows and is shown with every severity it changed."""
    from safe_framework.governance import store as gov
    from safe_framework.policy.context import DeploymentContext, as_record
    from safe_framework.policy.targets import get_target, set_deployment_context
    from safe_framework.store.db import write_tx
    from safe_framework.store.repo import append_event

    eng = engine()
    conn = eng.conn()
    try:
        t = get_target(conn, ref)
        raw = conn.execute("SELECT deployment_context_json FROM targets WHERE id=?", (t.id,)).fetchone()[0]
        current = DeploymentContext.from_json(raw)
        if exposure is None and authentication is None and data_sensitivity is None:
            out({"target": t.name, **as_record(current)}, as_json)
            return
        try:
            new = DeploymentContext(
                exposure=exposure or current.exposure,  # type: ignore[arg-type]
                authentication=authentication or current.authentication,  # type: ignore[arg-type]
                data_sensitivity=data_sensitivity or current.data_sensitivity,  # type: ignore[arg-type]
            )
        except ValueError as exc:
            raise ValidationFailed(f"invalid deployment context: {exc}") from exc
        with write_tx(conn):
            _t, before = set_deployment_context(conn, ref, new)
            payload = {"deployment_context": new.model_dump(), "previous": before}
            append_event(conn, None, "security", {"action": "target_deployment_context", "target_id": t.id, **payload})
            gov.append_audit(conn, gov.OwnerActor("cli"), "target.deployment_context", t.id, payload, target_id=t.id)
    finally:
        conn.close()
    out({"target": t.name, **as_record(new)}, as_json, lambda d: typer.echo(f"{d['target']}: {new.model_dump()}"))


@target_app.command("ai-permission")
@handle
def target_ai_permission(
    ref: Annotated[str, typer.Argument(help="Target name or ID.")],
    allow: Annotated[
        bool | None, typer.Option("--allow/--deny", help="Permit or withdraw AI providers' view of the target.")
    ] = None,
    as_json: JsonOpt = False,
) -> None:
    """Owner decision: whether AI providers other than the offline fake may see this target's content. Allowing it
    asks you to type the target name; the disclosure policy (`safe ai policy set`) still applies on top."""
    from safe_framework.governance import store as gov
    from safe_framework.policy.targets import get_target, set_ai_permission
    from safe_framework.store.db import write_tx
    from safe_framework.store.repo import append_event

    if allow is None:
        raise ValidationFailed("choose --allow or --deny")
    eng = engine()
    conn = eng.conn()
    try:
        name = get_target(conn, ref).name
        if allow:
            typed = typer.prompt(
                f"Allowing AI providers to see {name!r} is your disclosure decision. Type the target name to confirm",
                default="",
                show_default=False,
            )
            if typed.strip() != name:
                raise AuthorizationDenied("the target name did not match; nothing was changed")
        with write_tx(conn):
            t, before = set_ai_permission(conn, ref, allow)
            payload = {"ai_allowed": allow, "previous": before}
            append_event(conn, None, "security", {"action": "target_ai_permission", "target_id": t.id, **payload})
            gov.append_audit(conn, gov.OwnerActor("cli"), "target.ai_permission", t.id, payload, target_id=t.id)
    finally:
        conn.close()
    out(
        {"target": t.id, "name": t.name, "ai_allowed": allow, "previous": before},
        as_json,
        lambda d: typer.echo(f"{d['name']}: AI permission {'granted' if d['ai_allowed'] else 'withdrawn'}"),
    )


@target_app.command("remove")
@handle
def target_remove(ref: Annotated[str, typer.Argument(help="Target name or ID.")], as_json: JsonOpt = False) -> None:
    """Unregister a target (history is kept; the repository is never touched)."""
    from safe_framework.policy.targets import remove_target

    conn = engine().conn()
    try:
        t = remove_target(conn, ref)
    finally:
        conn.close()
    out({"removed": t.id}, as_json, lambda d: typer.echo(f"removed {d['removed']}"))


# ----------------------------------------------------------------------------- lifecycle


def _print_targets(d: dict[str, Any]) -> None:
    for t in d["targets"]:
        typer.echo(f"{t['name']:24} {t['id']}  {t['path']}")
    if not d["targets"]:
        typer.echo("no targets registered")


def _print_assessments(d: dict[str, Any]) -> None:
    for a in d["assessments"]:
        typer.echo(f"{a['id']}  {a['state']:28} {a['depth']:8} {a['target']} (simulated)")
    if not d["assessments"]:
        typer.echo("no assessments")


def _load_manifest(path: str | None) -> Any:
    if not path:
        return None
    from safe_framework.policy.manifest import load_manifest_file

    return load_manifest_file(Path(path))


def _print_status(st: dict[str, Any]) -> None:
    typer.echo(
        f"assessment {st['assessment_id']}  target={st['target']}  depth={st['depth']}  "
        f"mode=SIMULATED (no security analysis)"
    )
    typer.echo(f"state: {st['state']} — {st['state_reason']}")
    typer.echo(f"activity: {st['activity']['indicator']} ({st['activity']['detail']})")
    wu = st["work_units"]
    typer.echo(f"work units: {wu['completed']} of {wu['total']} completed (counted work, not an estimate)")
    if st["runner"]:
        r = st["runner"]
        typer.echo(
            f"runner: pid {r['pid']} alive={r['identity_verified_alive']} heartbeat_age={r['heartbeat_age_seconds']}s"
        )
    for p in st["phases"]:
        units = p.get("work_units", {})
        tag = " [simulated]" if p.get("simulated") else (" [NOT TESTED]" if p.get("state") == "SKIPPED" else "")
        typer.echo(f"  {p['phase']:14} {p.get('state', ''):20}{tag} {units if units else ''}")
    if st["cleanup_status"] not in ("not_applicable", "verified"):
        typer.echo(f"cleanup: {st['cleanup_status']}")
    if st["outcome"]:
        verdict = st["outcome"]["security_verdict"]
        note = " (no security analysis was performed)" if verdict == "NOT_ASSESSED" else ""
        typer.echo(f"security verdict: {verdict}{note}")


def _wait(eng: controller.Engine, aid: str, timeout: float | None) -> dict[str, Any]:
    deadline = None if timeout is None else time.monotonic() + timeout
    while True:
        st = controller.get_status(eng, aid)
        if st["state"] in FINAL:
            return st
        if deadline is not None and time.monotonic() > deadline:
            return st
        time.sleep(0.5)


def _final_exit(st: dict[str, Any], strict: bool) -> int:
    s = st["state"]
    if s == AssessmentState.COMPLETED.value:
        return int(ExitCode.OK)
    if s == AssessmentState.COMPLETED_WITH_LIMITATIONS.value:
        return int(ExitCode.LIMITATIONS) if strict else int(ExitCode.OK)
    if s in ("FAILED", "INTERRUPTED", "STOPPED"):
        return int(ExitCode.ASSESSMENT_UNSUCCESSFUL)
    return int(ExitCode.OK)


@app.command("plan")
@handle
def plan_cmd(
    target: Annotated[str, typer.Argument(help="Registered target name or ID.")],
    depth: Annotated[str, typer.Option("--depth", help="quick | standard | deep")] = "quick",
    capability: Annotated[
        list[str] | None, typer.Option("--capability", help="Select capabilities (repeatable; default: all).")
    ] = None,
    policy: Annotated[str, typer.Option("--policy", help="Selected aggressiveness policy (P1–P5).")] = "P1",
    as_json: JsonOpt = False,
) -> None:
    """Show the effective plan before an assessment: what runs, and why everything else is NOT TESTED."""
    data = controller.plan_view(engine(), target, depth, capabilities=capability or (), policy=policy)

    def human(d: dict[str, Any]) -> None:
        typer.echo(f"{d['target']} ({d['target_kind']}), depth {d['depth']}, policy {d['policy']}")
        for c in d["capabilities"]:
            why = "runs" if c["runs"] else "NOT TESTED: " + ", ".join(c["reasons"])
            typer.echo(f"  {c['capability']:20} {why}")
        for p in d["phases"]:
            typer.echo(f"  phase {p['phase']:14} {p['availability']:14} {', '.join(p['scanners']) or p['reason']}")

    out(data, as_json, human)


@app.command()
@handle
def assess(
    target: Annotated[str, typer.Argument(help="Registered target name or ID.")],
    depth: Annotated[str, typer.Option("--depth", help="quick | standard | deep")] = "quick",
    simulate: Annotated[
        bool,
        typer.Option("--simulate", help="Run the engine-validation profile (simulated phases; NO security analysis)."),
    ] = False,
    static: Annotated[
        bool,
        typer.Option(
            "--static",
            help="Run the sandboxed deterministic scanners: static analysis only; no AI or dynamic testing.",
        ),
    ] = False,
    ref: Annotated[str, typer.Option("--ref", help="Git ref to snapshot.")] = "HEAD",
    authorization: Annotated[str | None, typer.Option("--authorization", help="Authorization manifest (YAML).")] = None,
    idempotency_key: Annotated[str | None, typer.Option("--idempotency-key")] = None,
    foreground: Annotated[bool, typer.Option("--foreground", help="Run in this process (headless/CI).")] = False,
    wait: Annotated[bool, typer.Option("--wait", help="Wait for the final state.")] = False,
    timeout: Annotated[float | None, typer.Option("--timeout", help="Seconds to wait with --wait.")] = None,
    strict: Annotated[bool, typer.Option("--strict", help="Exit 8 when completed with limitations.")] = False,
    catalog: Annotated[
        list[str] | None,
        typer.Option("--catalog", help="Pin an imported standards catalog: ID or ID@VERSION (repeatable)."),
    ] = None,
    allow_draft_catalog: Annotated[bool, typer.Option("--allow-draft-catalog")] = False,
    allow_synthetic_catalog: Annotated[bool, typer.Option("--allow-synthetic-catalog")] = False,
    applicability_profile: Annotated[
        str | None,
        typer.Option(
            "--applicability-profile",
            help="Bind a SAFE applicability profile (`safe standards profiles`); its catalogs must be pinned.",
        ),
    ] = None,
    as_json: JsonOpt = False,
) -> None:
    """Create and start an assessment (idempotent)."""
    if depth not in ("quick", "standard", "deep"):
        raise ValidationFailed("depth must be quick, standard or deep")
    eng = engine()
    manifest = _load_manifest(authorization)
    selections = [CatalogSelection(c.partition("@")[0], c.partition("@")[2] or None) for c in (catalog or [])]
    row, created = controller.create_assessment(
        eng,
        target,
        depth,
        simulate=simulate,
        static=static,
        ref=ref,
        idempotency_key=idempotency_key,
        manifest=manifest,
        catalogs=selections,
        allow_draft_catalogs=allow_draft_catalog,
        allow_synthetic_catalogs=allow_synthetic_catalog,
        applicability_profile=applicability_profile,
    )
    aid = row["id"]
    _, spawned = controller.start_assessment(eng, aid, foreground=foreground)
    if foreground and spawned:
        controller.run_foreground(eng, aid)
    if wait or foreground:
        st = _wait(eng, aid, timeout)
        out({"created": created, **st}, as_json, _print_status)
        raise typer.Exit(_final_exit(st, strict))
    st = controller.get_status(eng, aid, reconcile_first=False)
    out(
        {"created": created, **st},
        as_json,
        lambda d: typer.echo(
            f"{'created' if d['created'] else 'existing'} assessment {d['assessment_id']} "
            f"({d['state']}); {'static analysis' if d.get('mode') == 'static' else 'SIMULATED phases only'}. "
            f"Follow with `safe status {d['assessment_id']}`."
        ),
    )


@app.command()
@handle
def status(
    assessment_id: Annotated[str | None, typer.Argument(help="Assessment ID (omit to list).")] = None,
    service: Annotated[bool, typer.Option("--service", help="Show the local service status.")] = False,
    watch: Annotated[bool, typer.Option("--watch", help="Refresh until a final state is reached.")] = False,
    as_json: JsonOpt = False,
) -> None:
    """Show assessment or service status (reconciles runner liveness first)."""
    eng = engine()
    if service:
        from safe_framework.service.server import read_service_info, service_running

        info = service_running(eng.layout)
        data = {
            "running": info is not None,
            "url": info["url"] if info else None,
            "pid": info["pid"] if info else None,
            "stale_record": info is None and read_service_info(eng.layout) is not None,
        }
        out(data, as_json, lambda d: typer.echo(f"service: {'running at ' + d['url'] if d['running'] else 'stopped'}"))
        if not data["running"]:
            raise typer.Exit(int(ExitCode.NOT_FOUND))
        return
    if assessment_id is None:
        controller.reconcile(eng)
        rows = controller.list_assessments(eng)
        out(
            {"assessments": rows},
            as_json,
            _print_assessments,
        )
        return
    st = controller.get_status(eng, assessment_id)
    if watch and not as_json:
        last = None
        while True:
            key = (st["state"], st["work_units"]["completed"], st["activity"]["indicator"])
            if key != last:
                _print_status(st)
                typer.echo("—")
                last = key
            if st["state"] in FINAL:
                break
            time.sleep(1.0)
            st = controller.get_status(eng, assessment_id)
        return
    if watch:
        st = _wait(eng, assessment_id, None)
    out(st, as_json, _print_status)


@app.command()
@handle
def stop(
    assessment_id: Annotated[str, typer.Argument(help="Assessment ID.")],
    force: Annotated[bool, typer.Option("--force", help="Kill owned processes immediately.")] = False,
    confirm_force: Annotated[bool, typer.Option("--confirm-force", help="Required with --force.")] = False,
    grace: Annotated[float | None, typer.Option("--grace", help="Seconds for graceful worker exit.")] = None,
    no_wait: Annotated[bool, typer.Option("--no-wait", help="Return after requesting the stop.")] = False,
    as_json: JsonOpt = False,
) -> None:
    """Stop an assessment: no further work is dispatched; owned workers end gracefully, then forcibly."""
    eng = engine()
    st = controller.stop_assessment(
        eng, assessment_id, force=force, confirm_force=confirm_force, grace=grace, wait=not no_wait
    )
    out(st, as_json, _print_status)
    if no_wait:
        return
    if st["state"] != "STOPPED":
        typer.echo("stop not confirmed: owned process cleanup could not be verified (see status/logs)", err=True)
        raise typer.Exit(int(ExitCode.ERROR))


@app.command()
@handle
def resume(
    assessment_id: Annotated[str, typer.Argument(help="Assessment ID.")],
    revalidate: Annotated[bool, typer.Option("--revalidate", help="Quarantine a changed snapshot and re-run.")] = False,
    retry_failed: Annotated[bool, typer.Option("--retry-failed", help="Re-run failed work units.")] = False,
    authorization: Annotated[str | None, typer.Option("--authorization", help="New authorization manifest.")] = None,
    foreground: Annotated[bool, typer.Option("--foreground")] = False,
    wait: Annotated[bool, typer.Option("--wait")] = False,
    timeout: Annotated[float | None, typer.Option("--timeout")] = None,
    strict: Annotated[bool, typer.Option("--strict")] = False,
    as_json: JsonOpt = False,
) -> None:
    """Resume a STOPPED, INTERRUPTED or FAILED assessment from its last checkpoint."""
    eng = engine()
    _row, notes = controller.resume_assessment(
        eng,
        assessment_id,
        revalidate=revalidate,
        retry_failed=retry_failed,
        foreground=foreground,
        manifest=_load_manifest(authorization),
    )
    for n in notes:
        typer.echo(f"note: {n}", err=True)
    if foreground:
        controller.run_foreground(eng, assessment_id)
    if wait or foreground:
        st = _wait(eng, assessment_id, timeout)
        out({"notes": notes, **st}, as_json, _print_status)
        raise typer.Exit(_final_exit(st, strict))
    st = controller.get_status(eng, assessment_id, reconcile_first=False)
    out({"notes": notes, **st}, as_json, lambda d: typer.echo(f"resumed {assessment_id} ({d['state']})"))


@app.command()
@handle
def logs(
    assessment_id: Annotated[str, typer.Argument(help="Assessment ID.")],
    after: Annotated[int, typer.Option("--after", help="Only events after this sequence number.")] = 0,
    limit: Annotated[int, typer.Option("--limit")] = 500,
    follow: Annotated[bool, typer.Option("--follow", help="Keep printing new events until a final state.")] = False,
    as_json: JsonOpt = False,
) -> None:
    """Print the redacted event log (JSON lines with --json)."""
    from safe_framework.store import repo

    eng = engine()
    conn = eng.conn()
    try:
        repo.get_assessment(conn, assessment_id)
        cursor = after
        while True:
            batch = repo.list_events(conn, assessment_id, after=cursor, limit=limit)
            for ev in batch:
                cursor = ev["seq"]
                if as_json:
                    typer.echo(json.dumps(ev, sort_keys=True))
                else:
                    typer.echo(
                        f"{ev['seq']:>6} {ev['created_at']} {ev['level']:7} {ev['type']:14} "
                        f"{json.dumps(ev['payload'], sort_keys=True)}"
                    )
            if not follow:
                break
            if repo.get_assessment(conn, assessment_id)["state"] in FINAL and not batch:
                break
            time.sleep(0.5)
    finally:
        conn.close()


# ----------------------------------------------------------------------------- service


@app.command()
@handle
def serve(
    port: Annotated[int | None, typer.Option("--port", help="Loopback port (default from config: 48765).")] = None,
    detach: Annotated[bool, typer.Option("--detach", help="Start in the background and return.")] = False,
    as_json: JsonOpt = False,
) -> None:
    """Start the local service on 127.0.0.1 (never on other interfaces)."""
    from safe_framework.service.server import check_port_available, service_running, service_url, wait_for_health
    from safe_framework.service.server import serve as run_serve
    from safe_framework.supervision.spawn import spawn_detached_service

    eng = engine()
    p = port or eng.config.service.port
    if detach:
        running = service_running(eng.layout)
        if running:
            out(
                {"url": running["url"], "already_running": True},
                as_json,
                lambda d: typer.echo(f"already running at {d['url']}"),
            )
            return
        check_port_available(eng.config.service.host, p)
        proc = spawn_detached_service(eng.layout, p)
        url = service_url(eng.config.service.host, p)
        if not wait_for_health(url):
            raise SafeError(f"service did not become healthy (pid {proc.pid}); see logs/service.log")
        out(
            {"url": url, "pid": proc.pid, "already_running": False},
            as_json,
            lambda d: typer.echo(f"SAFE service started at {d['url']}/ (pid {d['pid']}). Run `safe open`."),
        )
        return
    raise typer.Exit(run_serve(eng, port=p))


def _api(eng: controller.Engine) -> tuple[str, dict[str, str]]:
    from safe_framework.service.server import read_cli_token, service_running

    info = service_running(eng.layout)
    if info is None:
        raise NotFound("the SAFE service is not running (start it with `safe serve --detach`)")
    token = read_cli_token(eng.layout)
    if token is None:
        raise PrerequisiteMissing("CLI token not found; restart the service")
    return str(info["url"]), {"Authorization": f"Bearer {token}"}


@app.command()
@handle
def shutdown(
    stop_assessments: Annotated[
        bool, typer.Option("--stop-assessments", help="Also request a graceful stop of active assessments.")
    ] = False,
    as_json: JsonOpt = False,
) -> None:
    """Stop the local service. Running assessments continue unless --stop-assessments is given."""
    import httpx

    from safe_framework.service.server import service_running, terminate_service

    eng = engine()
    url, headers = _api(eng)
    try:
        r = httpx.post(
            f"{url}/api/v1/service/shutdown", json={"stop_assessments": stop_assessments}, headers=headers, timeout=10
        )
        result: dict[str, Any] = r.json() if r.status_code == 200 else {"error": r.status_code}
        method = "api"
    except httpx.HTTPError:
        result = {}
        method = "signal" if terminate_service(eng.layout) else "none"
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and service_running(eng.layout):
        time.sleep(0.2)
    stopped = service_running(eng.layout) is None
    out(
        {"stopped": stopped, "method": method, **result},
        as_json,
        lambda d: typer.echo("service stopped" if d["stopped"] else "service did not stop in time"),
    )
    if not stopped:
        raise typer.Exit(int(ExitCode.ERROR))


@app.command("open")
@handle
def open_cmd(
    start: Annotated[bool, typer.Option("--start", help="Start the service first if it is not running.")] = False,
    print_url: Annotated[
        bool, typer.Option("--print-url", help="Print the one-time URL instead of opening it.")
    ] = False,
    as_json: JsonOpt = False,
) -> None:
    """Open the console with a fresh one-time launch token (single use, short-lived)."""
    from safe_framework.service.security import create_launch_token
    from safe_framework.service.server import service_running, service_url, wait_for_health
    from safe_framework.supervision.spawn import spawn_detached_service

    eng = engine()
    info = service_running(eng.layout)
    if info is None:
        if not start:
            raise NotFound("the SAFE service is not running; use `safe open --start` or `safe serve --detach`")
        spawn_detached_service(eng.layout, eng.config.service.port)
        url = service_url(eng.config.service.host, eng.config.service.port)
        if not wait_for_health(url):
            raise SafeError("service did not become healthy; see logs/service.log")
        info = service_running(eng.layout)
        if info is None:
            raise SafeError("service did not record its identity")
    conn = eng.conn()
    try:
        token = create_launch_token(conn, eng.config.service.launch_token_ttl_seconds)
    finally:
        conn.close()
    url = f"{info['url']}/auth/launch#t={token}"
    if print_url:
        # Explicit request: the token is single use and expires quickly.
        if as_json:
            typer.echo(json.dumps({"url": url, "expires_in_seconds": eng.config.service.launch_token_ttl_seconds}))
        else:
            typer.echo(url)
        return
    opener = "/usr/bin/open" if sys.platform == "darwin" else shutil.which("xdg-open")
    if not opener or not os.path.exists(opener):
        raise PrerequisiteMissing("no browser opener available; use --print-url")
    subprocess.run([opener, url], check=False, stdin=subprocess.DEVNULL, timeout=30)
    out({"opened": info["url"]}, as_json, lambda d: typer.echo(f"opened the SAFE console at {d['opened']}/"))


console_app = typer.Typer(
    invoke_without_command=True,
    help="SAFE Console: `safe console` starts the service if needed and opens the console; "
    "`safe console stop` stops it.",
)
app.add_typer(console_app, name="console")


@console_app.callback()
@handle
def console_start(
    ctx: typer.Context,
    port: Annotated[int | None, typer.Option("--port", help="Loopback port (default from config: 48765).")] = None,
    print_url: Annotated[
        bool, typer.Option("--print-url", help="Print the one-time sign-in URL instead of opening a browser.")
    ] = False,
    as_json: JsonOpt = False,
) -> None:
    """One startup command: initialize if needed, start the loopback service (detached), open a signed-in console."""
    if ctx.invoked_subcommand is not None:
        return
    from safe_framework.service.security import create_launch_token
    from safe_framework.service.server import check_port_available, service_running, service_url, wait_for_health
    from safe_framework.supervision.spawn import spawn_detached_service

    initialized = False
    try:
        eng = engine()
    except PrerequisiteMissing as exc:
        if exc.error_code != "not_initialized":
            raise
        controller.initialize(CTX.state_dir, CTX.evidence_dir)
        initialized = True
        eng = engine()
    info = service_running(eng.layout)
    started = False
    if info is None:
        p = port or eng.config.service.port
        check_port_available(eng.config.service.host, p)
        spawn_detached_service(eng.layout, p)
        if not wait_for_health(service_url(eng.config.service.host, p)):
            raise SafeError("service did not become healthy; see logs/service.log in SAFE's state directory")
        info = service_running(eng.layout)
        if info is None:
            raise SafeError("service did not record its identity")
        started = True
    conn = eng.conn()
    try:
        token = create_launch_token(conn, eng.config.service.launch_token_ttl_seconds)
    finally:
        conn.close()
    url = f"{info['url']}/auth/launch#t={token}"
    result = {"console": f"{info['url']}/", "service_started": started, "initialized": initialized}
    if print_url:
        # Explicit request: the token is single use and expires quickly (same as `safe open --print-url`), so it is
        # printed unredacted in both output modes.
        ttl = eng.config.service.launch_token_ttl_seconds
        if as_json:
            typer.echo(json.dumps({**result, "sign_in_url": url, "expires_in_seconds": ttl}, indent=2, sort_keys=True))
        else:
            typer.echo(url)
        return
    opener = "/usr/bin/open" if sys.platform == "darwin" else shutil.which("xdg-open")
    if not opener or not os.path.exists(opener):
        raise PrerequisiteMissing("no browser opener available; use `safe console --print-url`")
    subprocess.run([opener, url], check=False, stdin=subprocess.DEVNULL, timeout=30)
    out(result, as_json, lambda d: typer.echo(f"SAFE Console opened at {d['console']} (stop with `safe console stop`)"))


@console_app.command("stop")
@handle
def console_stop(
    stop_assessments: Annotated[
        bool, typer.Option("--stop-assessments", help="Also request a graceful stop of active assessments.")
    ] = False,
    as_json: JsonOpt = False,
) -> None:
    """One shutdown command: stop the local service (assessments keep running unless --stop-assessments)."""
    shutdown(stop_assessments=stop_assessments, as_json=as_json)


@app.command("self-test")
@handle
def self_test(
    suite: Annotated[str, typer.Option("--suite", help="smoke.")] = "smoke",
    keep: Annotated[bool, typer.Option("--keep", help="Keep the temporary SAFE home for inspection.")] = False,
    as_json: JsonOpt = False,
) -> None:
    """Validate this installation's engine on synthetic fixtures in a temporary SAFE home.

    Measures engine behaviour only; it does not measure security detection (no detectors exist in M1).
    """
    from safe_framework.cli.selftest import run_self_test

    if suite != "smoke":
        raise ValidationFailed("only the 'smoke' suite exists (the evaluation benchmarks run from a source checkout)")
    report = run_self_test(keep=keep)

    def human(r: dict[str, Any]) -> None:
        for c in r["checks"]:
            typer.echo(f"[{'PASS' if c['passed'] else 'FAIL'}] {c['name']}: {redact_text(c['detail'])}")
        typer.echo(f"result: {'PASS' if r['passed'] else 'FAIL'} ({r['duration_s']}s); {r['note']}")

    out(report, as_json, human)
    if not report["passed"]:
        raise typer.Exit(int(ExitCode.ERROR))


from safe_framework.cli.ai_cmd import ai_app  # noqa: E402
from safe_framework.cli.dynamic_cmd import approvals_app, dynamic_app, runtime_app  # noqa: E402
from safe_framework.cli.findings_cmd import findings_app, scans_app  # noqa: E402
from safe_framework.cli.governance_cmd import (  # noqa: E402
    disposition,
    gate_app,
    remediation_app,
    report,
    risk_app,
    verify,
)
from safe_framework.cli.standards_cmd import schemas_app, standards_app  # noqa: E402
from safe_framework.cli.tools_cmd import tools_app  # noqa: E402

app.add_typer(tools_app, name="tools")
app.add_typer(ai_app, name="ai")
app.add_typer(runtime_app, name="runtime")
app.add_typer(dynamic_app, name="dynamic")
app.add_typer(approvals_app, name="approvals")
app.add_typer(findings_app, name="findings")
app.add_typer(scans_app, name="scans")
app.add_typer(standards_app, name="standards")
app.add_typer(schemas_app, name="schemas")
app.add_typer(gate_app, name="gate")
app.add_typer(risk_app, name="risk")
app.add_typer(remediation_app, name="remediation")
app.add_typer(backup_app, name="backup")
app.add_typer(assessment_app, name="assessment")
app.command("report")(report)
app.command("verify")(verify)
findings_app.command("disposition")(disposition)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
