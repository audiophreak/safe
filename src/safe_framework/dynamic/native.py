"""Native macOS runtime assessment in a disposable I3 VM (M11 C5, G-01; AC-M11-15…17).

A native session runs a signed ``.app`` from an artifact target inside a **fresh clone** of the owner-provisioned
golden macOS image (``runtime.macos_vm``): headless, no network route, no shared folders, isolation verified inside
the guest *before* the artifact is copied in, verified cleanup afterwards. Nothing runs on the host and nothing of
the owner's own system is touched.

SAFE drives the guest only through **typed operations** with fixed argument lists (no shell, no free-form command):

* ``install``: copy the ``.app`` into the guest (``/Users/Shared/safe-target``);
* ``snapshot``: file modes, owners and types under declared watch roots, before and after each launch;
* ``plant_symlink``: a symlink at a declared path pointing to a canary file, before launch;
* ``launch`` / ``terminate``: start the app with LaunchServices; stop it by the exact PID of its executable;
* ``processes``, ``listeners``, ``launchd``: process table, TCP listeners, installed LaunchAgents/Daemons with their
  Mach services (XPC);
* ``input``: write a declared synthetic input file (for example a malformed settings JSON) and relaunch;
* ``crash``: whether the app survived and whether a crash report appeared.

Findings are derived deterministically from those observations and are **runtime-confirmed by observation**, never
by a model: a world-writable file the app created (CWE-732), the same fixed /tmp path re-created on a second launch
(CWE-377), a planted symlink the app wrote through (CWE-59), a TCP listener on all interfaces (CWE-1327), and the app
terminating on a declared input (CWE-248). LaunchAgents and Mach services the app installs are reported as
observations. Native exploit validation and GUI automation are out of scope (owner decision 2026-12-06).
"""

from __future__ import annotations

import io
import json
import re
import tarfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from safe_framework.errors import AuthorizationDenied, ValidationFailed

GUEST_TARGET_DIR = "/Users/Shared/safe-target"
GUEST_CANARY_DIR = "/Users/Shared/safe-canary"
#: guest paths a spec may name: the guest user's home (``~/``), temporary directories and /Users/Shared
_ALLOWED_PREFIXES = ("~/", "/tmp/", "/private/tmp/", "/Users/Shared/")  # noqa: S108 - guest path inside the disposable VM
_SAFE_PATH = re.compile(r"^[A-Za-z0-9 ._/~@+-]{1,300}$")


def _guest_path(v: str) -> str:
    if not v.startswith(_ALLOWED_PREFIXES) and v not in ("/tmp", "/private/tmp", "/Users/Shared", "~"):  # noqa: S108 - guest path inside the disposable VM
        raise ValueError(f"guest path {v!r} must be under ~/, /tmp, /private/tmp or /Users/Shared")
    if not _SAFE_PATH.match(v) or ".." in PurePosixPath(v).parts:
        raise ValueError(f"guest path {v!r} contains unsupported characters or '..'")
    return v


class NativeInput(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,40}$")
    path: str
    content: str = Field(max_length=65_536)

    _p = field_validator("path")(classmethod(lambda cls, v: _guest_path(v)))


class NativeSpec(BaseModel):
    """What a native session does. Owner-written; validated; recorded with the session (its hash is bound)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = 1
    kind: Literal["macos_native"] = "macos_native"
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,40}$")
    app: str = Field(pattern=r"^[A-Za-z0-9 ._-]{1,100}\.app$")  # the .app inside the artifact target
    executable: str = Field(pattern=r"^[A-Za-z0-9 ._-]{1,100}$")  # Contents/MacOS/<executable>
    launch_seconds: float = Field(default=6.0, ge=1, le=60)
    watch_roots: tuple[str, ...] = Field(
        default=("~/Library/Application Support", "~/Library/LaunchAgents", "/tmp", "/Users/Shared"),  # noqa: S108 - guest path inside the disposable VM
        min_length=1,
        max_length=10,
    )
    symlink_probes: tuple[str, ...] = Field(default=(), max_length=10)
    inputs: tuple[NativeInput, ...] = Field(default=(), max_length=10)

    @field_validator("watch_roots", "symlink_probes")
    @classmethod
    def _paths(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_guest_path(p) for p in v)

    @property
    def sha256(self) -> str:
        import hashlib

        return hashlib.sha256(self.model_dump_json().encode()).hexdigest()


def load_native_spec(data: dict[str, Any]) -> NativeSpec:
    try:
        return NativeSpec.model_validate(data)
    except Exception as exc:  # pydantic ValidationError -> SAFE's documented error
        raise ValidationFailed(f"invalid native runtime spec: {exc}") from exc


# ------------------------------------------------------------------------------------------------- guest access


class Guest:
    """The typed operations, over any object with ``exec(argv) -> CompletedProcess`` and ``push_tar`` (a
    ``macos_vm.VMRun`` in production, a fake in tests). Every argv is a fixed list; no shell is involved."""

    def __init__(self, vm: Any, home: str) -> None:
        self.vm = vm
        self.home = home

    def path(self, p: str) -> str:
        return self.home + p[1:] if p.startswith("~") else p

    def run(self, argv: list[str]) -> tuple[int, str]:
        res = self.vm.exec(argv)
        return res.returncode, (res.stdout or b"").decode(errors="replace")

    def snapshot(self, roots: tuple[str, ...]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for r in roots:
            root = self.path(r)
            _rc, text = self.run(
                [
                    "/usr/bin/find",
                    "-H",  # follow a symlinked watch root (/tmp -> /private/tmp) but nothing below it
                    root,
                    "-xdev",
                    "-maxdepth",
                    "6",
                    "-exec",
                    "/usr/bin/stat",
                    "-f",
                    "%Lp\t%Su\t%HT\t%z\t%m\t%N",
                    "{}",
                    "+",
                ]
            )
            for line in text.splitlines():
                parts = line.split("\t", 5)
                if len(parts) != 6:
                    continue
                mode, owner, ftype, size, mtime, name = parts
                out[name] = {"mode": mode, "owner": owner, "type": ftype, "size": size, "mtime": mtime}
        return out

    def plant_symlink(self, link: str, canary: str) -> None:
        dest = self.path(link)
        self.run(["/bin/mkdir", "-p", str(PurePosixPath(dest).parent)])
        self.run(["/bin/mkdir", "-p", GUEST_CANARY_DIR])
        self.run(["/usr/bin/touch", canary])
        self.run(["/bin/rm", "-f", dest])
        self.run(["/bin/ln", "-s", canary, dest])

    def file_size(self, p: str) -> int | None:
        rc, text = self.run(["/usr/bin/stat", "-f", "%z", p])
        return int(text.strip()) if rc == 0 and text.strip().isdigit() else None

    def processes(self) -> list[dict[str, Any]]:
        _rc, text = self.run(["/bin/ps", "-axo", "pid=,ppid=,user=,command="])
        out = []
        for line in text.splitlines():
            m = re.match(r"^\s*(\d+)\s+(\d+)\s+(\S+)\s+(.*)$", line)
            if m:
                out.append({"pid": int(m.group(1)), "ppid": int(m.group(2)), "user": m.group(3), "command": m.group(4)})
        return out

    def app_pids(self, exe_path: str) -> list[int]:
        return [
            p["pid"] for p in self.processes() if p["command"] == exe_path or p["command"].startswith(exe_path + " ")
        ]

    def listeners(self) -> list[dict[str, Any]]:
        _rc, text = self.run(["/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"])
        out: list[dict[str, Any]] = []
        pid: int | None = None
        cmd = ""
        for line in text.splitlines():
            if line.startswith("p"):
                pid = int(line[1:]) if line[1:].isdigit() else None
            elif line.startswith("c"):
                cmd = line[1:]
            elif line.startswith("n") and pid is not None:
                out.append({"pid": pid, "command": cmd, "address": line[1:]})
        return out

    def launchd_jobs(self, paths: list[str]) -> list[dict[str, Any]]:
        jobs = []
        for p in paths:
            rc, text = self.run(["/usr/bin/plutil", "-convert", "json", "-o", "-", p])
            if rc != 0:
                continue
            try:
                d = json.loads(text)
            except json.JSONDecodeError:
                continue
            jobs.append(
                {
                    "plist": p,
                    "label": d.get("Label"),
                    "program": d.get("Program") or (d.get("ProgramArguments") or [None])[0],
                    "mach_services": sorted((d.get("MachServices") or {}).keys()),
                }
            )
        return jobs

    def launch(self, app_path: str) -> int:
        return self.run(["/usr/bin/open", "-g", app_path])[0]

    def terminate(self, exe_path: str) -> list[int]:
        pids = self.app_pids(exe_path)
        for pid in pids:  # exact executable path inside the disposable guest; never by name
            self.run(["/bin/kill", "-TERM", str(pid)])
        return pids

    def crash_reports(self) -> set[str]:
        rc, text = self.run(["/bin/ls", "-1", self.path("~/Library/Logs/DiagnosticReports")])
        return set(text.split()) if rc == 0 else set()

    def write_file(self, p: str, content: bytes) -> None:
        dest = PurePosixPath(self.path(p))
        # the VM copies files in only to plain scratch paths; stage there, then copy into place (argv, no shell)
        stage = f"{GUEST_CANARY_DIR}/inputs"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            info = tarfile.TarInfo("input.bin")
            info.size = len(content)
            info.mode = 0o600
            tar.addfile(info, io.BytesIO(content))
        self.vm.push_tar(buf.getvalue(), stage)
        self.run(["/bin/mkdir", "-p", str(dest.parent)])
        self.run(["/bin/cp", f"{stage}/input.bin", str(dest)])


def app_tar(app_dir: Path, arcname: str | None = None) -> bytes:
    """A tar of the .app bundle (regular files and directories only; symlinks inside the bundle are kept as links,
    never followed on the host)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        tar.add(str(app_dir), arcname=arcname or app_dir.name, recursive=True)
    return buf.getvalue()


# ------------------------------------------------------------------------------------------------- the run


@dataclass
class NativeFinding:
    finding_class: str
    cwe: str
    location: str
    title: str
    severity: str
    status: str  # runtime_confirmed | observed
    evidence: dict[str, Any]


@dataclass
class NativeResult:
    isolation: dict[str, Any]
    operations: list[dict[str, Any]] = field(default_factory=list)
    findings: list[NativeFinding] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)


def _world_writable(mode: str) -> bool:
    try:
        return bool(int(mode, 8) & 0o002)
    except ValueError:
        return False


def run_native(
    spec: NativeSpec,
    app_dir: Path,
    vm: Any,
    *,
    verify_isolation: Callable[[Any], dict[str, Any]],
    sleep: Callable[[float], None] = time.sleep,
) -> NativeResult:
    """Execute the typed operation plan in a booted, *not yet verified* VM clone. Fails closed: when isolation is not
    verified inside the guest, nothing of the target is copied in."""
    iso = verify_isolation(vm)
    if not iso.get("verified") or iso.get("isolation") != "I3":
        raise AuthorizationDenied("guest isolation was not verified as I3; the artifact was not copied in")
    res = NativeResult(isolation=iso)
    who = vm.exec(["/usr/bin/id", "-un"]).stdout.decode().strip()
    if not re.match(r"^[a-z_][a-z0-9_.-]{0,31}$", who):
        raise AuthorizationDenied("could not identify the guest user; nothing of the target was copied in")
    g = Guest(vm, f"/Users/{who}")

    def op(name: str, **data: Any) -> None:
        res.operations.append({"op": name, "at": round(time.time(), 3), **data})

    vm.exec(["/bin/mkdir", "-p", GUEST_TARGET_DIR])
    vm.push_tar(app_tar(app_dir, spec.app), GUEST_TARGET_DIR)
    app_path = f"{GUEST_TARGET_DIR}/{spec.app}"
    exe = f"{app_path}/Contents/MacOS/{spec.executable}"
    op("install", app=app_path)

    canaries: dict[str, str] = {}
    for i, link in enumerate(spec.symlink_probes):
        canary = f"{GUEST_CANARY_DIR}/canary-{i}"
        g.plant_symlink(link, canary)
        canaries[link] = canary
    op("plant_symlink", probes=sorted(canaries))

    before = g.snapshot(spec.watch_roots)
    op("snapshot", phase="before", entries=len(before))
    reports_before = g.crash_reports()
    op("launch", rc=g.launch(app_path))
    sleep(spec.launch_seconds)
    after = g.snapshot(spec.watch_roots)
    procs = g.app_pids(exe)
    listeners = [x for x in g.listeners() if x["pid"] in set(procs)]
    op("snapshot", phase="after_launch", entries=len(after))
    op("processes", app_pids=procs)
    op("listeners", app_listeners=listeners)
    if not procs:
        res.limitations.append("the app was not running after launch; runtime observations are incomplete")

    changed = {p: v for p, v in after.items() if before.get(p) != v}
    new_plists = [p for p in changed if "/LaunchAgents/" in p or "/LaunchDaemons/" in p if p.endswith(".plist")]
    jobs = g.launchd_jobs(new_plists)
    op("launchd", jobs=jobs)

    # CWE-732: files the app created or changed that other users can write
    for p, v in sorted(changed.items()):
        if v["type"] == "Regular File" and _world_writable(v["mode"]):
            launch_agent = p in new_plists
            res.findings.append(
                NativeFinding(
                    "native_launch_agent_world_writable" if launch_agent else "native_world_writable_file",
                    "CWE-732",
                    p,
                    (
                        "LaunchAgent plist is writable by other users"
                        if launch_agent
                        else "File created writable by other users"
                    ),
                    "high" if launch_agent else "medium",
                    "runtime_confirmed",
                    {"mode": v["mode"], "owner": v["owner"], "observed": "after launch, inside the I3 guest"},
                )
            )
    # CWE-59: a planted symlink the app wrote through
    for link, canary in sorted(canaries.items()):
        size = g.file_size(canary)
        if size is not None and size > 0:
            res.findings.append(
                NativeFinding(
                    "native_symlink_followed",
                    "CWE-59",
                    g.path(link),
                    "Write followed a planted symbolic link",
                    "high",
                    "runtime_confirmed",
                    {"canary": canary, "canary_bytes_written": size},
                )
            )
    # CWE-1327: TCP listener on all interfaces
    for x in listeners:
        if x["address"].startswith(("*:", "0.0.0.0:", "[::]:")):
            res.findings.append(
                NativeFinding(
                    "native_listener_all_interfaces",
                    "CWE-1327",
                    x["address"],
                    "TCP listener bound to all interfaces",
                    "medium",
                    "runtime_confirmed",
                    {"pid": x["pid"], "address": x["address"]},
                )
            )
    for j in jobs:
        res.findings.append(
            NativeFinding(
                "native_launchd_job_installed",
                "CWE-0",
                j["plist"],
                f"Installs launchd job {j['label']}"
                + (f" with Mach services {j['mach_services']}" if j["mach_services"] else ""),
                "info",
                "observed",
                j,
            )
        )

    # CWE-377: fixed temporary paths re-created on a second launch
    tmp_new = [
        p
        for p, v in changed.items()
        if v["type"] == "Regular File" and p.startswith(("/tmp/", "/private/tmp/"))  # noqa: S108 - guest path inside the disposable VM
    ]
    g.terminate(exe)
    sleep(1)
    for p in tmp_new:
        g.run(["/bin/rm", "-f", p])
    op("terminate_and_clear_tmp", cleared=tmp_new)

    # inputs (each followed by a relaunch); the last relaunch also re-checks the temporary paths
    for inp in spec.inputs:
        g.write_file(inp.path, inp.content.encode())
        op("input", input_name=inp.name, path=g.path(inp.path))
    op("launch", rc=g.launch(app_path), phase="second")
    sleep(spec.launch_seconds)
    second = g.snapshot(spec.watch_roots)
    alive = bool(g.app_pids(exe))
    new_reports = sorted(g.crash_reports() - reports_before)
    op("crash", alive=alive, crash_reports=new_reports)
    for p in tmp_new:
        if p in second:
            res.findings.append(
                NativeFinding(
                    "native_predictable_temp_file",
                    "CWE-377",
                    p,
                    "Fixed, predictable path under /tmp re-created on every launch",
                    "medium",
                    "runtime_confirmed",
                    {"first_launch": changed[p], "second_launch": second[p]},
                )
            )
    if spec.inputs and (not alive or new_reports):
        res.findings.append(
            NativeFinding(
                "native_crash_on_input",
                "CWE-248",
                ", ".join(i.name for i in spec.inputs),
                "App terminated on a declared synthetic input",
                "medium",
                "runtime_confirmed",
                {"alive_after_input": alive, "crash_reports": new_reports},
            )
        )
    g.terminate(exe)
    op("terminate")
    res.limitations += [
        "native runtime observation only: no exploit validation and no GUI automation (deferred by owner decision)",
        "observations cover the declared watch roots, symlink probes and inputs only",
    ]
    return res


# ------------------------------------------------------------------------------------------------- sessions


def _app_dir(snapshot: Path, spec: NativeSpec) -> tuple[Path, str]:
    """The .app inside an artifact snapshot: either the named bundle or the snapshot itself (when the registered
    artifact *is* the bundle). Returns the directory and the bundle name to use in the guest."""
    named = snapshot / spec.app
    if named.is_dir() and not named.is_symlink():
        return named, spec.app
    if (snapshot / "Contents" / "MacOS" / spec.executable).is_file():
        return snapshot, spec.app
    raise ValidationFailed(f"{spec.app} with executable {spec.executable} is not in the artifact snapshot")


def check_native_environment(env: Any) -> None:
    """AC-M11-15: a native session needs a ``macos_native`` environment authorized at isolation I3, disposable."""
    from safe_framework.schemas.common import EnvironmentClass, IsolationLevel

    if env.environment_class is not EnvironmentClass.MACOS_NATIVE:
        raise AuthorizationDenied("the manifest does not authorize a macos_native environment for this target")
    if env.isolation_level is not IsolationLevel.I3 or not env.disposable:
        raise AuthorizationDenied(
            "native runtime sessions run only in a disposable macOS VM (isolation I3); "
            f"the manifest authorizes {env.isolation_level.value if env.isolation_level else 'none'}"
        )


def start_native_session(
    engine: Any, assessment_id: str, manifest: Any, spec: NativeSpec, *, actor: str = "cli"
) -> dict[str, Any]:
    """Create a native session. Refused unless the manifest authorizes a ``macos_native`` environment at isolation
    I3 for the assessment's target (AC-M11-15), currently valid, and the static assessment is complete."""
    from datetime import UTC, datetime

    from safe_framework.dynamic import session as dyn
    from safe_framework.engine.states import TERMINAL_STATES
    from safe_framework.store import repo
    from safe_framework.store.db import write_tx
    from safe_framework.timeutil import now_iso

    now = datetime.now(UTC)
    if not (manifest.authorized_at <= now < manifest.valid_until):
        raise AuthorizationDenied("the authorization manifest is not currently valid")
    conn = engine.conn()
    try:
        a = repo.get_assessment(conn, assessment_id)
        if a["mode"] != "static" or a["state"] not in {s.value for s in TERMINAL_STATES}:
            raise ValidationFailed("native sessions follow a completed static assessment of the artifact")
        t = conn.execute("SELECT name, kind FROM targets WHERE id=?", (a["target_id"],)).fetchone()
        if t["kind"] != "artifact":
            raise ValidationFailed("native sessions run a signed .app from an artifact target")
        check_native_environment(dyn._env_auth(manifest, t["name"]))
        _app_dir(engine.layout.assessment_dir(assessment_id) / "snapshot", spec)
        sid = repo.new_id("dyn")
        with write_tx(conn):
            conn.execute(
                "INSERT INTO dynamic_sessions(id, assessment_id, target_id, state, state_reason, selected_policy,"
                " provider, manifest_sha256, manifest_json, runtime_spec_sha256, runtime_spec_json, created_at,"
                " updated_at) VALUES (?,?,?,'CREATED','created','P1','native-typed-operations',?,?,?,?,?,?)",
                (
                    sid,
                    assessment_id,
                    a["target_id"],
                    manifest.sha256(),
                    manifest.model_dump_json(),
                    spec.sha256,
                    spec.model_dump_json(),
                    now_iso(),
                    now_iso(),
                ),
            )
        dyn._transition(conn, sid, "PREPARING", f"native target {t['name']} (I3)", actor=actor)
        dyn._transition(conn, sid, "READY", "native session ready: run it with `safe dynamic native-run`", actor=actor)
        return {"session_id": sid, "state": "READY", "spec_sha256": spec.sha256, "isolation": "I3"}
    finally:
        conn.close()


def run_native_session(
    engine: Any,
    sid: str,
    *,
    vm_factory: Callable[[], Any] | None = None,
    verify: Callable[[Any], dict[str, Any]] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    actor: str = "cli",
) -> dict[str, Any]:
    """Run a READY native session in the foreground: fresh clone, boot, verify isolation, typed operations,
    evidence, findings, destroy and verify the clone is gone. A failure at any step stops and cleans up."""
    from safe_framework.ai.session import _store_evidence
    from safe_framework.dynamic import session as dyn
    from safe_framework.runtime import macos_vm as mv
    from safe_framework.store import repo
    from safe_framework.store.db import write_tx
    from safe_framework.timeutil import now_iso

    conn = engine.conn()
    try:
        row = dyn._session(conn, sid)
        if row["provider"] != "native-typed-operations":
            raise ValidationFailed("not a native session")
        if row["state"] != "READY":
            raise ValidationFailed(f"native session is {row['state']}; only READY sessions run")
        spec = NativeSpec.model_validate_json(row["runtime_spec_json"])
        if spec.sha256 != row["runtime_spec_sha256"]:
            raise AuthorizationDenied("the recorded native spec does not match its hash")
        from safe_framework.schemas.manifest_v2 import AuthorizationManifestV2

        manifest = AuthorizationManifestV2.model_validate_json(row["manifest_json"])
        from datetime import UTC, datetime

        if not (manifest.authorized_at <= datetime.now(UTC) < manifest.valid_until):
            raise AuthorizationDenied("the authorization manifest expired; nothing was started")
        aid = row["assessment_id"]
        app_dir, _app_name = _app_dir(engine.layout.assessment_dir(aid) / "snapshot", spec)
        dyn._transition(conn, sid, "RUNNING", "native session running in a disposable I3 VM", actor=actor)
        vm = vm_factory() if vm_factory is not None else mv.VMRun(native_vm_config(engine))
        verify_fn = verify or mv.verify_isolation
        result: NativeResult | None = None
        error: str | None = None
        cleanup: dict[str, Any] = {}
        try:
            vm.create()
            vm.boot()
            result = run_native(spec, app_dir, vm, verify_isolation=verify_fn, sleep=sleep)
        except Exception as exc:  # noqa: BLE001 - every failure is recorded and cleaned up, never swallowed
            error = f"{type(exc).__name__}: {str(exc)[:300]}"
        finally:
            try:
                cleanup = vm.destroy() or {}
            except Exception as exc:  # noqa: BLE001
                cleanup = {"verified_absent": False, "error": str(exc)[:300]}
        doc = {
            "session_id": sid,
            "spec": json.loads(spec.model_dump_json()),
            "isolation": None if result is None else result.isolation,
            "operations": [] if result is None else result.operations,
            "cleanup": cleanup,
            "error": error,
        }
        eid = _store_evidence(
            conn,
            engine,
            aid,
            "native-session.json",
            json.dumps(doc, sort_keys=True, indent=1, default=str).encode(),
            kind="runtime_native_observation",
            simulated=False,
        )
        limitations = [] if result is None else list(result.limitations)
        if not cleanup.get("verified_absent", False):
            limitations.append("VM clone removal could not be verified; `safe runtime recover` sweeps it")
        with write_tx(conn):
            for f in [] if result is None else result.findings:
                conn.execute(
                    "INSERT OR IGNORE INTO dynamic_findings(id, session_id, assessment_id, stable_id, finding_class,"
                    " location, title, severity, status, validation_state, evidence_json, actions_json,"
                    " production_applicability, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        repo.new_id("dfn"),
                        sid,
                        aid,
                        "SAFE-RT-" + repo.new_id("x")[2:14].upper(),
                        f.finding_class,
                        f.location[:500],
                        f"{f.title} ({f.cwe})"[:300],
                        f.severity,
                        f.status,
                        "VALIDATED" if f.status == "runtime_confirmed" else "NOT_REQUESTED",
                        json.dumps([eid]),
                        json.dumps([]),
                        "likely_applies",
                        now_iso(),
                        now_iso(),
                    ),
                )
        final = "FAILED" if error else "COMPLETED_WITH_LIMITATIONS"
        dyn._transition(
            conn,
            sid,
            final,
            error or f"native observation finished: {0 if result is None else len(result.findings)} findings",
            actor=actor,
            extra={"limitations_json": json.dumps(limitations)},
        )
        return {
            "session_id": sid,
            "state": final,
            "error": error,
            "evidence_id": eid,
            "findings": [] if result is None else [f.__dict__ for f in result.findings],
            "cleanup": cleanup,
            "limitations": limitations,
        }
    finally:
        conn.close()


def native_vm_config(engine: Any) -> Any:
    """The SAFE-owned Tart installation and VM storage of this SAFE home (the owner provisions the golden image)."""
    from safe_framework.runtime import macos_vm as mv
    from safe_framework.runtime.macos import TART_VERSION

    tools = engine.layout.state_dir / "tools"
    tart = tools / "tart" / TART_VERSION / "tart.app" / "Contents" / "MacOS" / "tart"
    vm = engine.layout.state_dir / "vm"
    if not tart.is_file():
        raise ValidationFailed("Tart is not installed in this SAFE home (`safe tools install tart`)")
    return mv.VMConfig(tart=tart, tart_home=vm / "tart-home", state_dir=vm / "state")
