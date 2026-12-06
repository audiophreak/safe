"""``safe runtime``, ``safe dynamic`` and ``safe approvals`` (M5).

Dynamic testing runs only against SAFE-managed isolated replicas (container_i2) or destinations named in an
owner-approved authorization manifest; proposals come from the deterministic synthetic provider (real inference
disabled). Approvals are owner decisions recorded through this authenticated local channel (``cli_tty``).
"""

from __future__ import annotations

import os
import signal
from typing import Annotated, Any

import typer

from safe_framework.adapters.base import CancelToken
from safe_framework.cli.common import engine, handle, out
from safe_framework.dynamic import approvals as ap
from safe_framework.dynamic import session as dyn
from safe_framework.dynamic.correlate import correlate
from safe_framework.dynamic.operations import OPERATIONS
from safe_framework.errors import PrerequisiteMissing
from safe_framework.runtime.docker import Docker, optional_docker
from safe_framework.runtime.environment import EnvironmentManager
from safe_framework.runtime.images import image_status
from safe_framework.runtime.macos import native_preflight, probe_native, vm_feasibility
from safe_framework.scanners.toolchain import tools_dir
from safe_framework.schemas.common import PolicyLevel

runtime_app = typer.Typer(no_args_is_help=True, help="Runtime isolation, tool images and environment cleanup.")
dynamic_app = typer.Typer(no_args_is_help=True, help="Dynamic assessment sessions.")
approvals_app = typer.Typer(no_args_is_help=True, help="Owner decisions on proposed exploit validations.")
JsonOpt = Annotated[bool, typer.Option("--json", help="Machine-readable JSON output on stdout.")]


def _print_session(d: dict[str, Any]) -> None:
    typer.echo(f"dynamic session {d['session_id']}  {d['state']}  policy {d['selected_policy']}  [{d['label']}]")
    if d.get("state_reason"):
        typer.echo(f"  reason: {d['state_reason']}")
    env = d.get("environment")
    if env:
        typer.echo(f"  environment {env['id']} {env['state']} isolation {env['isolation']} → {env['isolation_result']}")
    for a in d["actions"]:
        typer.echo(
            f"  {a['seq']:3} {a['origin']:12} {a['operation']:30} {a['decision']:17} {a['state']:16} "
            f"{(a['error'] or '')[:60]}"
        )
    for f in d["findings"]:
        typer.echo(f"  {f['id']} {f['finding_class']:34} {f['status']:18} {f['validation_state']}")
    for p in d["approvals"]:
        typer.echo(f"  approval {p['approval_id']} {p['state']} {p['operation']} confirm with {p['confirm_with']}")
    for lim in d["limitations"]:
        typer.echo(f"  limitation: {lim}")


@runtime_app.command("check")
@handle
def runtime_check(as_json: JsonOpt = False) -> None:
    """Isolation prerequisites: Docker, pinned images, native macOS facts, VM feasibility, tool availability."""
    eng = engine()
    data: dict[str, Any] = {}
    try:
        d = Docker(eng.config.runtime.docker_executable)
        v = d.version()
        info = d.info()
        data["docker"] = {
            "available": True,
            "client": (v.get("Client") or {}).get("Version"),
            "server": (v.get("Server") or {}).get("Version"),
            "os": info.get("OperatingSystem"),
            "kernel": info.get("KernelVersion"),
            "security_options": info.get("SecurityOptions"),
            "cgroup": info.get("CgroupVersion"),
            "memory_bytes": info.get("MemTotal"),
            "cpus": info.get("NCPU"),
            "images": image_status(d),
        }
    except PrerequisiteMissing as exc:
        data["docker"] = {"available": False, "reason": exc.message}
    data["isolation"] = {
        "container_i2": "verified per environment before any target runs (static + active probe)",
        "scanner_sandbox": "never used for target execution",
    }
    data["native_macos"] = {
        "preflight": native_preflight(probe_native()),
        "vm": vm_feasibility(
            evidence_dir=str(eng.layout.evidence_dir),
            vm_root=eng.layout.state_dir / "vm",
            tools_root=tools_dir(eng.layout),
        ),
    }
    tool_ok: dict[str, tuple[bool, str]] = {}
    try:
        from safe_framework.dynamic.runtime_tools import playwright_available
        from safe_framework.runtime import tools as rt

        st = {t["tool"]: t for t in rt.status(eng.layout, Docker(eng.config.runtime.docker_executable))}
        pw_ok, pw_why = playwright_available()
        tool_ok["browser."] = (
            st["safe-browser"]["available"] and pw_ok,
            st["safe-browser"]["reason"] if pw_ok else pw_why,
        )
        tool_ok["zap."] = (st["safe-zap"]["available"], st["safe-zap"]["reason"])
    except PrerequisiteMissing as exc:
        tool_ok = {"browser.": (False, exc.message), "zap.": (False, exc.message)}

    def op_status(name: str, o: Any) -> dict[str, Any]:
        if not o.available:
            return {"available": False, "reason": o.unavailable_reason}
        for prefix, (ok, why) in tool_ok.items():
            if name.startswith(prefix) and not ok:
                return {"available": False, "policy": o.policy.value, "reason": f"runtime tool unavailable: {why}"}
        return {"available": True, "policy": o.policy.value, "risk": o.risk.value}

    data["operations"] = {n: op_status(n, o) for n, o in sorted(OPERATIONS.items())}
    out(data, as_json)


tools_rt_app = typer.Typer(
    no_args_is_help=True, help="SAFE-managed browser and OWASP ZAP images for isolated replicas."
)
runtime_app.add_typer(tools_rt_app, name="tools")
ToolArg = Annotated[str, typer.Argument(help="safe-browser | safe-zap | all")]


def _tool_ids(tool: str) -> list[str]:
    from safe_framework.runtime import tools as rt

    if tool == "all":
        return list(rt.TOOLS)
    if tool not in rt.TOOLS:
        raise typer.BadParameter(f"unknown runtime tool {tool!r} (known: {', '.join(rt.TOOLS)}, all)")
    return [tool]


@tools_rt_app.command("status")
@handle
def rt_tools_status(as_json: JsonOpt = False) -> None:
    """Installed runtime tools: image id matches the receipt, versions, licences, sizes."""
    from safe_framework.dynamic.runtime_tools import playwright_available
    from safe_framework.runtime import tools as rt

    eng = engine()
    ok, why = playwright_available()
    out(
        {
            "tools": rt.status(eng.layout, Docker(eng.config.runtime.docker_executable)),
            "playwright": {"available": ok, "detail": why},
        },
        as_json,
    )


@tools_rt_app.command("install")
@handle
def rt_tools_install(tool: ToolArg = "all", as_json: JsonOpt = False) -> None:
    """Build a pinned tool image (owner-authorized download; integrity-verified; the only networked SAFE build)."""
    from safe_framework.runtime import tools as rt

    eng = engine()
    d = Docker(eng.config.runtime.docker_executable)
    out({"installed": [rt.install(eng.layout, d, t) for t in _tool_ids(tool)]}, as_json)


@tools_rt_app.command("remove")
@handle
def rt_tools_remove(tool: ToolArg, as_json: JsonOpt = False) -> None:
    """Remove a SAFE tool image (label-verified) and its receipt."""
    from safe_framework.runtime import tools as rt

    eng = engine()
    d = Docker(eng.config.runtime.docker_executable)
    out({"removed": [rt.remove(eng.layout, d, t) for t in _tool_ids(tool)]}, as_json)


@runtime_app.command("recover")
@handle
def runtime_recover(as_json: JsonOpt = False) -> None:
    """Tear down environments of ended sessions and SAFE-labelled orphans of this installation."""
    eng = engine()
    out({"recovered": EnvironmentManager(eng, Docker(eng.config.runtime.docker_executable)).recover()}, as_json)


@dynamic_app.command("start")
@handle
def dyn_start(
    assessment: Annotated[str, typer.Argument(help="Completed static assessment ID.")],
    runtime_spec: Annotated[str, typer.Option("--runtime-spec", help="Owner-provided runtime specification (YAML).")],
    manifest: Annotated[str, typer.Option("--manifest", help="Authorization manifest v2 (YAML).")],
    policy: Annotated[
        str, typer.Option("--policy", help="P1 … P5 (bounded by the manifest and code ceilings).")
    ] = "P2",
    as_json: JsonOpt = False,
) -> None:
    """Provision and verify an isolated replica (or check the manifest's staging destination)."""
    eng = engine()
    st = dyn.start_session(
        eng,
        assessment,
        spec=dyn.load_spec(runtime_spec),
        manifest=dyn.load_manifest(manifest),
        policy=PolicyLevel(policy),
        docker=optional_docker(eng.config.runtime.docker_executable),
    )
    out(st, as_json, _print_session)


@dynamic_app.command("native-start")
@handle
def native_start(
    assessment: Annotated[str, typer.Argument(help="Completed static assessment of an artifact (.app) target.")],
    native_spec: Annotated[str, typer.Option("--native-spec", help="Native runtime specification (YAML).")],
    manifest: Annotated[str, typer.Option("--manifest", help="Authorization manifest v2: macos_native, I3 (YAML).")],
    as_json: JsonOpt = False,
) -> None:
    """Create a native macOS runtime session. Refused unless the manifest authorizes a disposable macOS VM (I3)."""
    from safe_framework.dynamic import native

    st = native.start_native_session(
        engine(), assessment, dyn.load_manifest(manifest), native.load_native_spec(dyn._read_owner_file(native_spec))
    )
    out(st, as_json)


@dynamic_app.command("native-run")
@handle
def native_run(
    session_id: Annotated[str, typer.Argument(help="READY native session ID.")],
    as_json: JsonOpt = False,
) -> None:
    """Run a native session in the foreground: fresh VM clone, isolation verified in the guest, typed observation
    operations, evidence, findings, verified clone removal."""
    from safe_framework.dynamic import native

    res = native.run_native_session(engine(), session_id)

    def human(d: dict[str, Any]) -> None:
        typer.echo(f"{d['session_id']}: {d['state']}" + (f" — {d['error']}" if d["error"] else ""))
        for f in d["findings"]:
            typer.echo(f"  {f['status']:18} {f['cwe']:9} {f['location']}  {f['title']}")
        typer.echo(f"  clone removed and verified: {d['cleanup'].get('verified_absent')}")

    out(res, as_json, human)


@dynamic_app.command("run")
@handle
def dyn_run(
    session: Annotated[str, typer.Argument()],
    as_json: JsonOpt = False,
    rounds: Annotated[int, typer.Option("--rounds", min=1, max=10)] = 3,
) -> None:
    """Run the adaptive workflow in the foreground (Ctrl-C stops dispatch; the environment is cleaned up)."""
    eng = engine()
    cancel = CancelToken()
    old = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    for s in old:
        signal.signal(s, lambda *_: cancel.cancel("interrupted by signal"))
    try:
        st = dyn.run_session(
            eng, session, docker=optional_docker(eng.config.runtime.docker_executable), max_rounds=rounds, cancel=cancel
        )
    finally:
        for s, h in old.items():
            signal.signal(s, h)
    out(st, as_json, _print_session)


@dynamic_app.command("status")
@handle
def dyn_status(session: Annotated[str, typer.Argument()], as_json: JsonOpt = False) -> None:
    out(dyn.status(engine(), session), as_json, _print_session)


@dynamic_app.command("list")
@handle
def dyn_list(assessment: Annotated[str | None, typer.Argument()] = None, as_json: JsonOpt = False) -> None:
    out({"sessions": dyn.list_sessions(engine(), assessment)}, as_json)


@dynamic_app.command("stop")
@handle
def dyn_stop(session: Annotated[str, typer.Argument()], as_json: JsonOpt = False) -> None:
    eng = engine()
    out(
        dyn.stop_session(eng, session, docker=optional_docker(eng.config.runtime.docker_executable)),
        as_json,
        _print_session,
    )


@dynamic_app.command("finish")
@handle
def dyn_finish(
    session: Annotated[str, typer.Argument()],
    without_pending: Annotated[bool, typer.Option("--without-pending", help="Required.")] = False,
    as_json: JsonOpt = False,
) -> None:
    """Finish while validations are still pending (they are cancelled; findings keep their evidence)."""
    if not without_pending:
        raise PrerequisiteMissing("pass --without-pending to finish without the pending validations")
    eng = engine()
    out(
        dyn.finish_session(eng, session, docker=optional_docker(eng.config.runtime.docker_executable)),
        as_json,
        _print_session,
    )


@dynamic_app.command("resume")
@handle
def dyn_resume(session: Annotated[str, typer.Argument()], as_json: JsonOpt = False) -> None:
    """Resume an interrupted session on a freshly provisioned replica (old approvals no longer bind)."""
    eng = engine()
    out(
        dyn.resume_session(eng, session, docker=optional_docker(eng.config.runtime.docker_executable)),
        as_json,
        _print_session,
    )


@dynamic_app.command("correlate")
@handle
def dyn_correlate(session: Annotated[str, typer.Argument()], as_json: JsonOpt = False) -> None:
    """Link runtime-confirmed findings with static and AI findings (basis and strength recorded)."""
    out({"correlations": correlate(engine(), session)}, as_json)


@approvals_app.command("list")
@handle
def approvals_list(
    session: Annotated[str | None, typer.Option("--session")] = None,
    state: Annotated[str | None, typer.Option("--state")] = None,
    as_json: JsonOpt = False,
) -> None:
    eng = engine()
    conn = eng.conn()
    try:
        rows = ap.list_requests(conn, session_id=session, state=state)
    finally:
        conn.close()

    def human(d: dict[str, Any]) -> None:
        for r in d["approvals"]:
            typer.echo(
                f"{r['approval_id']} {r['state']:20} {r['operation']:22} {r['finding_id']} policy {r['policy']} "
                f"expires {r['expires_at']} confirm with {r['confirm_with']}"
            )
            typer.echo(
                f"   parameters {r['parameters']}  effects {r['expected_effects']}  side effects "
                f"{r['potential_side_effects']}  data {r['data_modification']}  limits {r['resource_limits']}"
            )

    out({"approvals": rows}, as_json, human)


def _decide(approval_id: str, decision: str, confirm: str | None, note: str, as_json: bool) -> None:
    eng = engine()
    res = dyn.decide_approval(
        eng,
        approval_id,
        decision,
        channel="cli_tty",
        principal_id=f"cli:{os.getuid()}",
        confirm=confirm,
        note=note,
        actor="cli",
        docker=None,
    )
    out(res, as_json, lambda d: typer.echo(f"{d['approval_id']}: {d['state']}"))


ConfirmOpt = Annotated[str | None, typer.Option("--confirm", help="First 12 characters of the binding hash.")]
NoteOpt = Annotated[str, typer.Option("--note")]


@approvals_app.command("approve")
@handle
def approvals_approve(
    approval_id: Annotated[str, typer.Argument()],
    confirm: ConfirmOpt = None,
    note: NoteOpt = "",
    as_json: JsonOpt = False,
) -> None:
    """Approve exactly this controlled validation (typed binding-hash confirmation required)."""
    _decide(approval_id, "approve", confirm, note, as_json)


@approvals_app.command("report-only")
@handle
def approvals_report_only(
    approval_id: Annotated[str, typer.Argument()], note: NoteOpt = "", as_json: JsonOpt = False
) -> None:
    """Report the finding without further validation."""
    _decide(approval_id, "report_only", None, note, as_json)


@approvals_app.command("deny")
@handle
def approvals_deny(approval_id: Annotated[str, typer.Argument()], note: NoteOpt = "", as_json: JsonOpt = False) -> None:
    _decide(approval_id, "deny", None, note, as_json)


@approvals_app.command("stop")
@handle
def approvals_stop(approval_id: Annotated[str, typer.Argument()], note: NoteOpt = "", as_json: JsonOpt = False) -> None:
    """Deny and stop the whole dynamic session."""
    _decide(approval_id, "stop_assessment", None, note, as_json)


@approvals_app.command("revoke")
@handle
def approvals_revoke(
    approval_id: Annotated[str, typer.Argument()], note: NoteOpt = "", as_json: JsonOpt = False
) -> None:
    """Revoke an approval (before start: never executes; during execution: stops at the next checkpoint)."""
    _decide(approval_id, "revoke", None, note, as_json)
