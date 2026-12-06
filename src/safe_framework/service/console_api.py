"""Console read models and console-specific actions (M6). No assessment logic lives here.

Every route delegates to the engine, the dynamic session module, the AI modules or the runtime
manager, which enforce authorization, policy and state rules. The console never decides anything
itself, so a client that skips the UI gains nothing. Values are labelled by provenance:

* **measured**: SAFE observed it now (disk free, load average, Docker facts);
* **reported**: recorded by a component (heartbeat age, tool receipt);
* **unavailable**: SAFE cannot know it.

Hostile content (target names, file paths, scanner output, model output, logs, evidence) is returned as
JSON strings only, never as HTML. Evidence is served only for an assessment that owns it; the content is
size-capped, redacted and wrapped in JSON.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from typing import Annotated, Any, Literal

import yaml
from fastapi import FastAPI, Query, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from safe_framework.ai import billing as ai_billing
from safe_framework.ai import session as ai_session
from safe_framework.ai.findings import list_ai_findings
from safe_framework.dynamic import session as dyn_session
from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.errors import NotFound, SafeError, ValidationFailed
from safe_framework.fsutil import read_contained
from safe_framework.redaction import redact, redact_text
from safe_framework.reporting.collect import collect_findings
from safe_framework.scanners.findings import findings_document
from safe_framework.scanners.toolchain import inventory
from safe_framework.store import repo
from safe_framework.supervision.spawn import minimal_env, open_private_log
from safe_framework.version import version_info

STARTED = time.monotonic()
MAX_EVIDENCE_BYTES = 512 * 1024
MAX_DOC_BYTES = 256 * 1024
ACTIVE_STATES = (
    "QUEUED",
    "PREPARING",
    "RUNNING",
    "WAITING_FOR_APPROVAL",
    "WAITING_FOR_DEPENDENCY",
    "STOP_REQUESTED",
    "STOPPING",
)


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DynamicStartBody(_Body):
    assessment: str = Field(min_length=1, max_length=40)
    #: Owner-provided runtime specification and authorization manifest (YAML text or JSON object).
    runtime_spec: str | dict[str, Any]
    manifest: str | dict[str, Any]
    policy: Literal["P1", "P2", "P3", "P4", "P5"] = "P2"


class DynamicRunBody(_Body):
    rounds: int = Field(default=3, ge=1, le=10)


def _doc(value: str | dict[str, Any], what: str) -> dict[str, Any]:
    if isinstance(value, dict):
        raw = json.dumps(value)
        if len(raw) > MAX_DOC_BYTES:
            raise ValidationFailed(f"{what} is too large")
        return value
    if len(value.encode()) > MAX_DOC_BYTES:
        raise ValidationFailed(f"{what} is too large")
    try:
        data = yaml.safe_load(value)
    except yaml.YAMLError as exc:
        raise ValidationFailed(f"{what} is not valid YAML/JSON") from exc
    if not isinstance(data, dict):
        raise ValidationFailed(f"{what} must be a mapping")
    return data


def _check_env(env_id: str) -> None:
    if not re.fullmatch(r"env_[0-9a-f]{20}", env_id):
        raise ValidationFailed("invalid environment id")


def _check_evidence(eid: str) -> None:
    if not re.fullmatch(r"evd_[0-9a-f]{20}", eid):
        raise ValidationFailed("invalid evidence id")


def _docker_summary(engine: Engine) -> dict[str, Any]:
    from safe_framework.runtime.docker import Docker

    try:
        d = Docker(engine.config.runtime.docker_executable, timeout=15)
        info = d.info()
        return {
            "available": True,
            "source": "measured",
            "server": info.get("ServerVersion"),
            "os": info.get("OperatingSystem"),
            "architecture": info.get("Architecture"),
            "memory_bytes": info.get("MemTotal"),
            "cpus": info.get("NCPU"),
        }
    except (SafeError, OSError) as exc:
        msg = exc.message if isinstance(exc, SafeError) else exc.__class__.__name__
        return {"available": False, "source": "unavailable", "reason": redact_text(msg)[:200]}


def _runtime_tools(engine: Engine) -> list[dict[str, Any]]:
    from safe_framework.runtime import tools as rt
    from safe_framework.runtime.docker import Docker

    try:
        d = Docker(engine.config.runtime.docker_executable, timeout=15)
        return [
            {k: t.get(k) for k in ("tool", "title", "version", "available", "reason", "image_bytes", "licence")}
            for t in rt.status(engine.layout, d)
        ]
    except (SafeError, OSError):
        return [
            {"tool": t.id, "title": t.title, "version": t.version, "available": False, "reason": "Docker unavailable"}
            for t in rt.TOOLS.values()
        ]


def _providers(engine: Engine) -> list[dict[str, Any]]:
    from safe_framework.ai.providers import build_provider

    ai = engine.config.ai
    rows = []
    for pid in ("fake", "manual", "claude_code", "anthropic_api"):
        try:
            st = build_provider(pid, ai, workdir=engine.layout.run_dir).status()
        except SafeError as exc:
            st = {"provider": pid, "available": False, "reason": exc.message}
        rec = ai.billing.get(pid)
        rows.append(
            {
                "provider": pid,
                "available": bool(st.get("available")),
                "reason": redact_text(str(st.get("reason", "")))[:300],
                "simulated": bool(st.get("simulated", pid == "fake")),
                "enabled": pid in ai.enabled_providers,
                "billing_class": ai_billing.billing_class(ai, pid),
                "inference_authorized": bool(rec and rec.inference_authorized)
                if pid in ai_billing.SAFE_INITIATED
                else None,
            }
        )
    return rows


def _native_vm(engine: Engine) -> dict[str, Any]:
    from safe_framework.runtime.macos import vm_feasibility
    from safe_framework.scanners.toolchain import tools_dir

    vm = vm_feasibility(
        evidence_dir=str(engine.layout.evidence_dir),
        vm_root=engine.layout.state_dir / "vm",
        tools_root=tools_dir(engine.layout),
    )
    return {"available": False, "detail": vm, "blockers": [str(b) for b in (vm.get("blockers") or [])][:20]}


def _environments(engine: Engine, *, open_only: bool = True) -> list[dict[str, Any]]:
    conn = engine.conn()
    try:
        q = (
            "SELECT e.id, e.session_id, e.assessment_id, e.environment_class, e.isolation, e.state, e.state_reason,"
            " e.created_at, e.updated_at, e.last_verified_at FROM runtime_environments e"
        )
        q += " WHERE e.state != 'cleaned'" if open_only else ""
        return [dict(r) for r in conn.execute(q + " ORDER BY e.created_at DESC LIMIT 100")]
    finally:
        conn.close()


def _system() -> dict[str, Any]:
    try:
        load = list(os.getloadavg())
    except OSError:
        load = None
    mem: int | None = None
    try:
        pages, size = os.sysconf("SC_PHYS_PAGES"), os.sysconf("SC_PAGE_SIZE")
        mem = int(pages * size) if pages > 0 and size > 0 else None
    except (ValueError, OSError):
        mem = None
    return {"load_average": load, "cpu_count": os.cpu_count(), "memory_total_bytes": mem}


def _overview(engine: Engine, assessment_id: str) -> dict[str, Any]:
    st = controller.get_status(engine, assessment_id)
    state = st["state"]
    conn = engine.conn()
    try:
        runs = conn.execute(
            "SELECT adapter_id, tool_id, tool_version, outcome, reason FROM scanner_runs WHERE assessment_id=?"
            " ORDER BY adapter_id, created_at",
            (assessment_id,),
        ).fetchall()
        by_status: dict[str, int] = {}
        for r in conn.execute(
            "SELECT severity, count(*) n FROM findings WHERE assessment_id=? GROUP BY severity", (assessment_id,)
        ):
            by_status[r["severity"]] = int(r["n"])
        models = conn.execute(
            "SELECT provider, requested_model, effective_models_json, count(*) AS requests FROM ai_requests"
            " WHERE assessment_id=? GROUP BY provider, requested_model, effective_models_json",
            (assessment_id,),
        ).fetchall()
    finally:
        conn.close()
    resumable = state in ("STOPPED", "INTERRUPTED", "WAITING_FOR_DEPENDENCY")
    return {
        **st,
        "capabilities": {
            "stop": state in ("QUEUED", "PREPARING", "RUNNING", "WAITING_FOR_APPROVAL", "WAITING_FOR_DEPENDENCY"),
            "force_stop": state in ("STOP_REQUESTED", "STOPPING", "RUNNING", "PREPARING"),
            "resume": resumable,
            "retry_failed": resumable or state == "COMPLETED_WITH_LIMITATIONS",
        },
        "scanners": [dict(r) for r in runs],
        "models": [
            {
                "provider": m["provider"],
                "requested_model": m["requested_model"],
                "effective_models": json.loads(m["effective_models_json"] or "[]"),
                "requests": m["requests"],
            }
            for m in models
        ],
        "findings_summary": {"total": sum(by_status.values()), "by_severity": by_status},
        "dynamic_sessions": dyn_session.list_sessions(engine, assessment_id),
        "ai_sessions": ai_session.list_sessions(engine, assessment_id),
    }


def _unified(engine: Engine, assessment_id: str) -> dict[str, Any]:
    conn = engine.conn()
    try:
        a = repo.get_assessment(conn, assessment_id)
        doc = findings_document(conn, assessment_id)
        ai_rows = conn.execute("SELECT id FROM ai_sessions WHERE assessment_id=?", (assessment_id,)).fetchall()
        dyn_rows = conn.execute(
            "SELECT id, state, selected_policy FROM dynamic_sessions WHERE assessment_id=?", (assessment_id,)
        ).fetchall()
        out: list[dict[str, Any]] = []
        simulated_run = a["mode"] == "simulated"
        # M11 G-33: the same evidence class and finding category the reports show (one canonical derivation)
        classes = {c["ref"]: c for c in collect_findings(conn, assessment_id)}

        def cls(ref: str) -> dict[str, Any]:
            c = classes.get(ref, {})
            return {"confirmation_class": c.get("confirmation_class"), "category": c.get("category")}

        for f in doc["findings"]:
            out.append(
                {
                    "source": "static",
                    "id": f["id"],
                    "title": f["title"],
                    "severity": f["severity"],
                    "status": f["kind"],
                    "confidence": None,
                    "cwe": f["cwe"],
                    "cve": f["cve"],
                    "cvss": f["cvss"],
                    "location": f"{f['path']}:{f['start_line'] or ''}".rstrip(":") if f["path"] else None,
                    "discipline": f["discipline"],
                    "evidence": [o["evidence_id"] for o in f["observations"] if o.get("evidence_id")],
                    "basis": {"source_evidence": [o["tool_rule"] for o in f["observations"]]},
                    "simulated": simulated_run,
                    "production_applicability": None,
                    **cls(f"static:{f['fingerprint']}"),
                }
            )
        for s in ai_rows:
            for f in list_ai_findings(conn, s["id"]):
                out.append(
                    {
                        "source": "ai",
                        "session": s["id"],
                        "id": f["id"],
                        "title": f["title"],
                        "severity": f["severity"],
                        "severity_source": f["severity_source"],
                        "proposed_severity": f["proposed_severity"],
                        "status": f["status"],
                        "confidence": f["confidence"],
                        "cwe": f["cwe"],
                        "cve": [],
                        "cvss": None,  # never a CVSS for AI findings (engine rule)
                        "location": f"{f['path']}:{f['start_line']}" if f["path"] else None,
                        "discipline": f["category"],
                        "evidence": f["evidence"],
                        "basis": f["evidence_basis"],
                        "simulated": bool(f.get("simulated", False)),
                        "production_applicability": None,
                        **cls(f"ai:{f['id']}"),
                    }
                )
        for s in dyn_rows:
            for f in dyn_session.list_findings(conn, s["id"]):
                out.append(
                    {
                        "source": "runtime",
                        "session": s["id"],
                        "id": f["id"],
                        "title": f["title"],
                        "severity": f["severity"],
                        "status": f["status"],
                        "confidence": None,
                        "cwe": [],
                        "cve": [],
                        "cvss": None,
                        "location": f["location"],
                        "discipline": f["finding_class"],
                        "evidence": f["evidence"],
                        "basis": {"runtime_evidence": f["evidence"], "validation_state": f["validation_state"]},
                        "simulated": False,
                        "production_applicability": f["production_applicability"],
                        **cls(f"runtime:{f['id']}"),
                    }
                )
        return {
            "assessment_id": assessment_id,
            "mode": a["mode"],
            "simulated": simulated_run,
            "security_verdict": "NOT_ASSESSED",
            "scanner_runs": [
                {k: r[k] for k in ("adapter_id", "tool_id", "tool_version", "outcome", "reason")}
                for r in doc["scanner_runs"]
            ],
            "dynamic_sessions": [dict(r) for r in dyn_rows],
            "findings": out,
            "note": "Statuses are SAFE's evidence levels, not verdicts. No consolidated report or verdict exists "
            "before M7. Simulated results are never security results.",
        }
    finally:
        conn.close()


def _evidence(engine: Engine, assessment_id: str, eid: str) -> dict[str, Any]:
    conn = engine.conn()
    try:
        repo.get_assessment(conn, assessment_id)
        row = conn.execute(
            "SELECT id, assessment_id, kind, relpath, sha256, size_bytes, sensitivity, simulated, created_at"
            " FROM evidence WHERE id=? AND assessment_id=?",
            (eid, assessment_id),
        ).fetchone()
    finally:
        conn.close()
    if row is None:  # unknown id or another assessment's evidence: indistinguishable to the caller
        raise NotFound("evidence not found for this assessment")
    data = read_contained(engine.layout.assessment_dir(assessment_id), row["relpath"], max_bytes=64 * 1024 * 1024)
    truncated = len(data) > MAX_EVIDENCE_BYTES
    text = data[:MAX_EVIDENCE_BYTES].decode("utf-8", "replace")
    content: Any = text
    if row["relpath"].endswith(".json") and not truncated:
        try:
            content = redact(json.loads(text))
        except json.JSONDecodeError:
            content = redact_text(text)
    else:
        content = redact_text(text)
    return {
        "id": row["id"],
        "assessment_id": assessment_id,
        "kind": row["kind"],
        "sha256": row["sha256"],
        "size_bytes": row["size_bytes"],
        "sensitivity": row["sensitivity"],
        "simulated": bool(row["simulated"]),
        "created_at": row["created_at"],
        "truncated": truncated,
        "content": content,
    }


def spawn_dynamic_executor(engine: Engine, sid: str, rounds: int) -> int:
    """Detached executor (own session/process group): closing the browser never stops the assessment."""
    log_fd = open_private_log(engine.layout.logs_dir / f"dynamic-{sid}.log")
    try:
        proc = subprocess.Popen(
            [sys.executable, "-m", "safe_framework.dynamic.executor", "--session", sid, "--rounds", str(rounds)],
            stdin=subprocess.DEVNULL,
            stdout=log_fd,
            stderr=log_fd,
            cwd=engine.layout.state_dir,
            env=minimal_env(engine.layout),
            start_new_session=True,
            close_fds=True,
        )
    finally:
        os.close(log_fd)
    from safe_framework.supervision.spawn import track_child

    track_child(proc)
    return proc.pid


def register(app: FastAPI, engine: Engine, *, actor: Any, port: int) -> None:
    @app.get("/api/v1/dashboard")
    def dashboard() -> dict[str, Any]:
        conn = engine.conn()
        try:
            db_ok = conn.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            pending = conn.execute("SELECT count(*) FROM approval_requests WHERE state='PENDING'").fetchone()[0]
        finally:
            conn.close()
        rows = controller.list_assessments(engine, limit=100)
        try:
            du = shutil.disk_usage(engine.layout.evidence_dir)
            storage = {"free_bytes": du.free, "total_bytes": du.total, "source": "measured"}
        except OSError:
            storage = {"free_bytes": None, "total_bytes": None, "source": "unavailable"}
        return {
            "service": {
                "version": version_info().get("version"),
                "uptime_seconds": round(time.monotonic() - STARTED, 1),
                "port": port,
                "database": "ok" if db_ok else "failed integrity check",
            },
            "storage": storage,
            "system": _system(),
            "assessments": {
                "active": [r for r in rows if r["state"] in ACTIVE_STATES][:20],
                "recent": [r for r in rows if r["state"] not in ACTIVE_STATES][:10],
            },
            "approvals_pending": int(pending),
            "tools": [
                {
                    "tool_id": t.get("tool_id") or t.get("id"),
                    "version": t.get("version"),
                    "available": bool(t.get("available") or t.get("installed")),
                    "reason": str(t.get("reason") or t.get("status") or ""),
                }
                for t in (inventory(engine.layout).get("tools") or [])
            ],
            "runtime_tools": _runtime_tools(engine),
            "providers": _providers(engine),
            "metered_authorization_usd": str(engine.config.ai.budget.metered_authorization_usd),
            "runtime": {"docker": _docker_summary(engine), "native_vm": _native_vm(engine)},
            "environments": _environments(engine),
        }

    @app.get("/api/v1/plan")
    def plan(
        target: Annotated[str, Query(min_length=1, max_length=64)],
        depth: Literal["quick", "standard", "deep"] = "standard",
        policy: Literal["P1", "P2", "P3", "P4", "P5"] = "P1",
        capabilities: Annotated[str, Query(max_length=600)] = "",
    ) -> dict[str, Any]:
        caps = [c for c in capabilities.split(",") if c]
        return controller.plan_view(engine, target, depth, capabilities=caps, policy=policy)

    @app.get("/api/v1/runtime")
    def runtime() -> dict[str, Any]:
        from safe_framework.dynamic.runtime_tools import playwright_available
        from safe_framework.runtime.images import image_status

        docker = _docker_summary(engine)
        images: list[dict[str, Any]] = []
        if docker["available"]:
            from safe_framework.runtime.docker import Docker

            images = image_status(Docker(engine.config.runtime.docker_executable, timeout=15))
        ok, why = playwright_available()
        return {
            "docker": docker,
            "base_images": images,
            "tools": _runtime_tools(engine),
            "playwright": {"available": ok, "detail": why},
            "isolation": {
                "profile": "container_i2",
                "network": "internal network only; no published ports; reachability via docker-exec relay",
                "verification": "static inspection + active probe (no default route, no egress) before any target "
                "traffic; tool containers egress-checked before use",
            },
            "native_vm": _native_vm(engine),
            "environments": _environments(engine, open_only=False)[:50],
        }

    @app.get("/api/v1/runtime/environments/{env_id}")
    def environment(env_id: str) -> dict[str, Any]:
        _check_env(env_id)
        conn = engine.conn()
        try:
            r = conn.execute("SELECT * FROM runtime_environments WHERE id=?", (env_id,)).fetchone()
            if r is None:
                raise NotFound("runtime environment not found")
            inv = [
                {
                    k: x[k]
                    for k in (
                        "kind",
                        "name",
                        "docker_id",
                        "recorded_at",
                        "created_at",
                        "destroyed_at",
                        "verified_absent",
                    )
                }
                for x in conn.execute("SELECT * FROM runtime_resources WHERE environment_id=? ORDER BY id", (env_id,))
            ]
            checks = [
                dict(x)
                for x in conn.execute(
                    "SELECT action_id, result, detail, created_at FROM runtime_identity_checks WHERE environment_id=?"
                    " ORDER BY id DESC LIMIT 50",
                    (env_id,),
                )
            ]
        finally:
            conn.close()
        rep = json.loads(r["isolation_report_json"] or "{}")
        if isinstance(rep.get("probe"), dict):
            rep["probe"].pop("raw", None)
        return {
            "id": r["id"],
            "session_id": r["session_id"],
            "assessment_id": r["assessment_id"],
            "environment_class": r["environment_class"],
            "isolation": r["isolation"],
            "state": r["state"],
            "state_reason": r["state_reason"],
            "isolation_report": rep,
            "replica": json.loads(r["replica_json"] or "{}"),
            "baseline": {
                k: v
                for k, v in json.loads(r["baseline_json"] or "{}").items()
                if k in ("fingerprint_sha256", "resets", "recorded_at")
            },
            "inventory": inv,
            "identity_checks": checks,
            "credentials": "disposable; never shown",
        }

    @app.get("/api/v1/ai/providers")
    def ai_providers() -> dict[str, Any]:
        ai = engine.config.ai
        return {
            "providers": _providers(engine),
            "routes": {k: v.model_dump() for k, v in ai.routes.items()},
            "budget": ai.budget.model_dump(mode="json"),
            "real_inference": "disabled unless the owner records authorization in configuration (M4 gate)",
            "enforcement_note": ai_billing.ENFORCEMENT_NOTE,
        }

    @app.get("/api/v1/settings")
    def settings() -> dict[str, Any]:
        cfg = engine.config
        return {
            "read_only": False,
            "editable_in_console": [
                "ai.routes (provider, model, effort per role)",
                "concurrency limits",
                "runtime.keep_awake",
                "governance.owner_identity",
            ],
            "how_to_change": "the console edits only the settings listed as editable (validated by the backend); "
            "provider enablement, budgets, billing, network, registration roots and the release policy file are "
            "changed in config.yaml in SAFE's state directory or with the CLI",
            "service": cfg.service.model_dump(mode="json"),
            "storage": cfg.storage.model_dump(mode="json"),
            "concurrency": cfg.concurrency.model_dump(mode="json"),
            "supervision": cfg.supervision.model_dump(mode="json"),
            "targets": cfg.targets.model_dump(mode="json"),
            "runtime": cfg.runtime.model_dump(mode="json"),
            "governance": cfg.governance.model_dump(mode="json"),
            "ai": {
                "enabled_providers": list(cfg.ai.enabled_providers),
                "routes": {k: v.model_dump() for k, v in cfg.ai.routes.items()},
                "budget": cfg.ai.budget.model_dump(mode="json"),
            },
            "paths": {
                "state_dir": "SAFE state directory (private)",
                "evidence_dir": "SAFE evidence directory (private)",
            },
            "browser_storage": "none: the console keeps no tokens, credentials or evidence in browser storage",
        }

    @app.get("/api/v1/audit")
    def audit(
        after: Annotated[int, Query(ge=0)] = 0,
        limit: Annotated[int, Query(ge=1, le=500)] = 200,
        type: Annotated[str | None, Query(pattern=r"^[a-z_]{2,30}$")] = None,  # noqa: A002
        assessment: str | None = None,
    ) -> dict[str, Any]:
        conn = engine.conn()
        try:
            q = "SELECT * FROM events WHERE seq > ?"
            args: list[Any] = [after]
            if type:
                q += " AND type = ?"
                args.append(type)
            if assessment:
                if not re.fullmatch(r"asm_[0-9a-zA-Z]{1,36}", assessment):
                    raise ValidationFailed("invalid assessment id")
                q += " AND assessment_id = ?"
                args.append(assessment)
            rows = conn.execute(q + " ORDER BY seq DESC LIMIT ?", (*args, limit)).fetchall()
            return {"events": [redact(repo.event_row_to_dict(r)) for r in rows]}
        finally:
            conn.close()

    @app.get("/api/v1/assessments/{assessment_id}/overview")
    def overview(assessment_id: str) -> dict[str, Any]:
        _check_id(assessment_id)
        return _overview(engine, assessment_id)

    @app.get("/api/v1/assessments/{assessment_id}/findings/unified")
    def unified(assessment_id: str) -> dict[str, Any]:
        _check_id(assessment_id)
        return _unified(engine, assessment_id)

    @app.get("/api/v1/assessments/{assessment_id}/evidence/{evidence_id}")
    def evidence(assessment_id: str, evidence_id: str) -> dict[str, Any]:
        _check_id(assessment_id)
        _check_evidence(evidence_id)
        return _evidence(engine, assessment_id, evidence_id)

    # ---------------------------------------------------------------- dynamic sessions (console actions)
    @app.post("/api/v1/dynamic/sessions", status_code=201)
    def dynamic_start(body: DynamicStartBody, request: Request) -> dict[str, Any]:
        from safe_framework.runtime.docker import optional_docker
        from safe_framework.runtime.spec import RuntimeSpec
        from safe_framework.schemas.common import PolicyLevel
        from safe_framework.schemas.manifest_v2 import AuthorizationManifestV2

        _check_id(body.assessment)
        try:
            spec = RuntimeSpec.model_validate(_doc(body.runtime_spec, "runtime specification"))
            manifest = AuthorizationManifestV2.model_validate(_doc(body.manifest, "authorization manifest"))
        except ValidationError as exc:  # field locations only; values are never echoed
            locs = sorted({".".join(str(x) for x in e["loc"]) for e in exc.errors()})[:10]
            raise ValidationFailed(f"{exc.title}: {exc.error_count()} invalid field(s): {', '.join(locs)}") from exc
        return dyn_session.start_session(
            engine,
            body.assessment,
            spec=spec,
            manifest=manifest,
            policy=PolicyLevel(body.policy),
            docker=optional_docker(engine.config.runtime.docker_executable),
            actor=actor(request),
        )

    @app.post("/api/v1/dynamic/sessions/{session_id}/run")
    def dynamic_run(session_id: str, body: DynamicRunBody) -> dict[str, Any]:
        _check_prefixed(session_id, "dyn")
        st = dyn_session.status(engine, session_id)
        if st["state"] not in ("READY", "WAITING_FOR_APPROVAL"):
            raise ValidationFailed(f"dynamic session is {st['state']}; run needs READY or WAITING_FOR_APPROVAL")
        pid = spawn_dynamic_executor(engine, session_id, body.rounds)
        return {"session_id": session_id, "executor": "spawned", "pid": pid}

    @app.post("/api/v1/dynamic/sessions/{session_id}/finish")
    def dynamic_finish(session_id: str, request: Request) -> dict[str, Any]:
        from safe_framework.runtime.docker import optional_docker

        _check_prefixed(session_id, "dyn")
        return dyn_session.finish_session(
            engine, session_id, actor=actor(request), docker=optional_docker(engine.config.runtime.docker_executable)
        )

    @app.post("/api/v1/dynamic/sessions/{session_id}/resume")
    def dynamic_resume(session_id: str, request: Request) -> dict[str, Any]:
        from safe_framework.runtime.docker import optional_docker

        _check_prefixed(session_id, "dyn")
        return dyn_session.resume_session(
            engine, session_id, actor=actor(request), docker=optional_docker(engine.config.runtime.docker_executable)
        )


def _check_prefixed(value: str, prefix: str) -> None:
    if not re.fullmatch(rf"{prefix}_[0-9a-f]{{20}}", value):
        raise ValidationFailed("invalid identifier")


def _check_id(assessment_id: str) -> None:
    if not (assessment_id.startswith("asm_") and len(assessment_id) <= 40 and assessment_id[4:].isalnum()):
        raise ValidationFailed("invalid assessment id")
