"""FastAPI control plane: lifecycle operations backed by the engine controller (ARC-02).

No assessment logic lives here; every route delegates to :mod:`safe_framework.engine.controller`.
OpenAPI/docs endpoints are disabled to minimise surface. All request bodies are strict Pydantic
models (unknown fields rejected); errors never echo input values or stack traces.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import threading
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from safe_framework.ai import billing as ai_billing
from safe_framework.ai import session as ai_session
from safe_framework.ai.findings import list_ai_findings
from safe_framework.dynamic import approvals as dyn_approvals
from safe_framework.dynamic import session as dyn_session
from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.errors import AuthorizationDenied, SafeError, ValidationFailed
from safe_framework.policy.manifest import parse_manifest
from safe_framework.policy.targets import list_targets, register_target
from safe_framework.redaction import redact, redact_text
from safe_framework.scanners.findings import findings_document
from safe_framework.scanners.interop import to_sarif
from safe_framework.scanners.toolchain import inventory
from safe_framework.schemas.common import canonical_json
from safe_framework.service.security import (
    SESSION_COOKIE,
    GatewaySettings,
    Principal,
    SecurityGateway,
    consume_launch_token,
    create_session,
    revoke_session,
)
from safe_framework.standards.assessment import assessment_coverage
from safe_framework.standards.descriptors import load_descriptors
from safe_framework.standards.exports import coverage_csv, coverage_json
from safe_framework.standards.models import CATALOG_ID_RE
from safe_framework.standards.store import CatalogSelection, CatalogStore
from safe_framework.store import repo
from safe_framework.version import version_info

STATIC_DIR = Path(__file__).parent / "static"
#: Production static export of the SAFE Console (built from ``console/`` by tools/build_console.py).
CONSOLE_DIR = Path(__file__).parent / "console"
CONSOLE_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",  # React Server Component payloads of the static export
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".png": "image/png",
    ".woff2": "font/woff2",
}
_CONSOLE_PATH = re.compile(r"^[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*$")
_INLINE_SCRIPT = re.compile(rb"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.S)
_hash_cache: dict[tuple[str, int, int], str] = {}
log = logging.getLogger("safe.service")


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LaunchBody(_Body):
    token: str = Field(min_length=10, max_length=100)


class TargetBody(_Body):
    path: str = Field(min_length=1, max_length=4096)
    name: str = Field(min_length=1, max_length=63)
    attest: bool
    ai_allowed: bool = False
    kind: Literal["source_repository", "git_revision", "artifact", "container_image"] = "source_repository"
    ref: str | None = Field(default=None, max_length=200)
    image_ref: str | None = Field(default=None, max_length=200)


class AssessmentBody(_Body):
    target: str = Field(min_length=1, max_length=64)
    depth: Literal["quick", "standard", "deep"] = "quick"
    simulate: bool = False
    static: bool = False
    ref: str = Field(default="HEAD", min_length=1, max_length=200)
    idempotency_key: str | None = Field(default=None, max_length=128)
    authorization_manifest: dict[str, Any] | None = None
    capabilities: list[str] | None = Field(default=None, max_length=14)
    #: UI-02 (M8): baselines to pin (current imported versions) and an applicability profile
    catalogs: list[Annotated[str, Field(pattern=CATALOG_ID_RE)]] | None = Field(default=None, max_length=8)
    applicability_profile: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9-]{1,48}$")


class StopBody(_Body):
    force: bool = False
    confirm_force: bool = False
    grace_seconds: float | None = Field(default=None, ge=0, le=300)


class ResumeBody(_Body):
    revalidate: bool = False
    retry_failed: bool = False


class DecisionBody(_Body):
    decision: Literal["approve", "report_only", "deny", "stop_assessment", "revoke"]
    confirm: str | None = Field(default=None, max_length=64)
    note: str = Field(default="", max_length=1000)


class ShutdownBody(_Body):
    stop_assessments: bool = False


def _principal(request: Request) -> Principal | None:
    p: Principal | None = request.scope.get("state", {}).get("principal")
    return p


def _actor(request: Request) -> str:
    p = _principal(request)
    return f"api:{p.kind}" if p else "api"


def create_app(
    engine: Engine, settings: GatewaySettings, *, on_shutdown_request: Callable[[], None] | None = None
) -> SecurityGateway:
    sup_interval = engine.config.service.reconcile_interval_seconds
    stop_flag = threading.Event()

    def reconcile_loop() -> None:
        while not stop_flag.wait(sup_interval):
            try:
                controller.reconcile(engine)
            except Exception:
                log.exception("reconciliation pass failed")

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await asyncio.to_thread(controller.reconcile, engine)  # startup reconciliation (HOST-10)
        t = threading.Thread(target=reconcile_loop, name="reconcile", daemon=True)
        t.start()
        conn = engine.conn()
        try:
            repo.append_event(conn, None, "service", {"action": "service_started", "pid": os.getpid()})
        finally:
            conn.close()
        yield
        stop_flag.set()

    app = FastAPI(title="SAFE local API", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    @app.exception_handler(SafeError)
    async def _safe_error(_r: Request, exc: SafeError) -> JSONResponse:
        return JSONResponse({"error": redact(exc.to_dict())}, status_code=exc.http_status)

    @app.exception_handler(RequestValidationError)
    async def _validation(_r: Request, exc: RequestValidationError) -> JSONResponse:
        errs = [
            {"loc": [str(x) for x in e.get("loc", ())], "msg": redact_text(str(e.get("msg", "")))} for e in exc.errors()
        ][:20]
        return JSONResponse(
            {"error": {"code": "validation_error", "message": "invalid request", "details": errs}}, status_code=422
        )

    @app.exception_handler(Exception)
    async def _internal(_r: Request, _exc: Exception) -> JSONResponse:
        return JSONResponse({"error": {"code": "internal_error", "message": "internal error"}}, status_code=500)

    # ------------------------------------------------------------------ launch page (one-time token exchange)
    @app.get("/auth/launch", include_in_schema=False)
    def launch_page() -> FileResponse:
        return FileResponse(STATIC_DIR / "launch.html", media_type="text/html")

    @app.get("/static/{name}", include_in_schema=False)
    def static(name: str) -> Response:
        allowed = {"launch.js": "text/javascript"}
        if name not in allowed:
            return JSONResponse({"error": {"code": "not_found", "message": "not found"}}, status_code=404)
        return FileResponse(STATIC_DIR / name, media_type=allowed[name])

    # ------------------------------------------------------------------ auth
    @app.post("/auth/launch")
    def launch(body: LaunchBody) -> JSONResponse:
        conn = engine.conn()
        try:
            if not consume_launch_token(conn, body.token):
                raise AuthorizationDenied("launch token is invalid, expired or already used", code="launch_rejected")
            _sid, token, csrf = create_session(conn, engine.config.service.session_idle_hours)
        finally:
            conn.close()
        resp = JSONResponse({"csrf_token": csrf, "session": "established"})
        resp.set_cookie(
            SESSION_COOKIE,
            token,
            httponly=True,
            samesite="strict",
            path="/",
            max_age=int(engine.config.service.session_idle_hours * 3600),
        )
        return resp

    @app.get("/auth/session")
    def session_info(request: Request) -> dict[str, Any]:
        p = _principal(request)
        return {"principal": p.kind if p else None, "csrf_token": p.csrf_token if p else None}

    @app.post("/auth/logout")
    def logout(request: Request) -> JSONResponse:
        p = _principal(request)
        if p and p.kind == "session":
            conn = engine.conn()
            try:
                revoke_session(conn, p.id)
            finally:
                conn.close()
        resp = JSONResponse({"session": "revoked"})
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    # ------------------------------------------------------------------ service
    @app.get("/api/v1/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "safe"}

    @app.get("/api/v1/service")
    def service_info() -> dict[str, Any]:
        from safe_framework.adapters.fake import adapter_capabilities

        return {
            "version": version_info(),
            "pid": os.getpid(),
            "capabilities": {
                "assessment_modes": ["simulated (labelled; never a security result)", "static (real scanners)"],
                "adapters": [c.model_dump(mode="json") for c in adapter_capabilities(engine.config.ai)],
                "dynamic_testing": "isolated replicas (container_i2) and manifest-authorized staging; P1–P5 policy",
                "runtime_tools": "browser (Playwright/Chromium) and OWASP ZAP inside isolated replicas when installed",
                "ai_providers": "fake and manual enabled; real inference disabled (owner authorization required)",
                "native_macos_runtime": "unavailable (requires a disposable macOS VM, I3)",
                "security_verdict": "NOT_ASSESSED until M7 reporting",
            },
        }

    @app.post("/api/v1/service/shutdown")
    def shutdown(body: ShutdownBody, request: Request) -> dict[str, Any]:
        stopped: list[str] = []
        if body.stop_assessments:
            for a in controller.list_assessments(engine, limit=500):
                if a["state"] in ("QUEUED", "PREPARING", "RUNNING", "WAITING_FOR_APPROVAL", "WAITING_FOR_DEPENDENCY"):
                    controller.stop_assessment(engine, a["id"], wait=False, actor=_actor(request))
                    stopped.append(a["id"])
        if on_shutdown_request is not None:
            on_shutdown_request()
        return {"shutdown": "requested", "stop_requested_for": stopped}

    # ------------------------------------------------------------------ targets
    @app.get("/api/v1/targets")
    def targets() -> dict[str, Any]:
        conn = engine.conn()
        try:
            return {"targets": [t.public_dict() for t in list_targets(conn)]}
        finally:
            conn.close()

    @app.post("/api/v1/targets", status_code=201)
    def add_target(body: TargetBody, request: Request) -> dict[str, Any]:
        conn = engine.conn()
        try:
            t = register_target(
                conn,
                engine.layout,
                body.path,
                body.name,
                attested=body.attest,
                ai_allowed=body.ai_allowed,
                allowed_roots=engine.config.targets.api_registration_roots,
                actor=_actor(request),
                kind=body.kind,
                ref=body.ref,
                image_ref=body.image_ref,
            )
            return t.public_dict()
        finally:
            conn.close()

    # ------------------------------------------------------------------ assessments
    @app.get("/api/v1/assessments")
    def assessments() -> dict[str, Any]:
        return {"assessments": controller.list_assessments(engine)}

    @app.post("/api/v1/assessments", status_code=201)
    def create(body: AssessmentBody, request: Request) -> JSONResponse:
        manifest = parse_manifest(body.authorization_manifest) if body.authorization_manifest else None
        row, created = controller.create_assessment(
            engine,
            body.target,
            body.depth,
            simulate=body.simulate,
            static=body.static,
            ref=body.ref,
            idempotency_key=body.idempotency_key,
            manifest=manifest,
            actor=_actor(request),
            capabilities=body.capabilities,
            catalogs=[CatalogSelection(c) for c in body.catalogs or ()],
            applicability_profile=body.applicability_profile,
        )
        controller.start_assessment(engine, row["id"], actor=_actor(request))
        st = controller.get_status(engine, row["id"], reconcile_first=False)
        return JSONResponse({"created": created, **st}, status_code=201 if created else 200)

    @app.get("/api/v1/assessments/{assessment_id}")
    def status(assessment_id: str) -> dict[str, Any]:
        _check_id(assessment_id)
        return controller.get_status(engine, assessment_id)

    @app.post("/api/v1/assessments/{assessment_id}/stop")
    def stop(assessment_id: str, body: StopBody, request: Request) -> dict[str, Any]:
        _check_id(assessment_id)
        return controller.stop_assessment(
            engine,
            assessment_id,
            force=body.force,
            confirm_force=body.confirm_force,
            grace=body.grace_seconds,
            wait=False,
            actor=_actor(request),
        )

    @app.post("/api/v1/assessments/{assessment_id}/resume")
    def resume(assessment_id: str, body: ResumeBody, request: Request) -> dict[str, Any]:
        _check_id(assessment_id)
        _row, notes = controller.resume_assessment(
            engine, assessment_id, revalidate=body.revalidate, retry_failed=body.retry_failed, actor=_actor(request)
        )
        return {"notes": notes, **controller.get_status(engine, assessment_id, reconcile_first=False)}

    @app.get("/api/v1/assessments/{assessment_id}/events")
    def events(assessment_id: str, after: int = 0, limit: int = 500) -> dict[str, Any]:
        _check_id(assessment_id)
        conn = engine.conn()
        try:
            repo.get_assessment(conn, assessment_id)
            return {"events": repo.list_events(conn, assessment_id, after=max(0, after), limit=limit)}
        finally:
            conn.close()

    @app.get("/api/v1/assessments/{assessment_id}/events/stream")
    async def stream(assessment_id: str, request: Request, after: int = 0) -> StreamingResponse:
        _check_id(assessment_id)
        conn = engine.conn()
        try:
            repo.get_assessment(conn, assessment_id)
        finally:
            conn.close()
        return _sse(engine, request, assessment_id, after)

    @app.get("/api/v1/events/stream")
    async def global_stream(request: Request, after: int = 0) -> StreamingResponse:
        return _sse(engine, request, None, after)

    # ------------------------------------------------------------------ standards (read-only)
    # Catalog import, exclusions and uncertainty decisions are owner actions on the CLI only;
    # the API exposes read-only views and exports.
    @app.get("/api/v1/standards")
    def standards() -> dict[str, Any]:
        conn = engine.conn()
        try:
            imported = CatalogStore.list(conn)
        finally:
            conn.close()
        return {
            "descriptors": [
                {
                    "catalog_id": d.catalog_id,
                    "version": d.version,
                    "authority": d.authority.value,
                    "status": d.status.value,
                    "pinned": d.pinned,
                    "licence": d.licence,
                    "redistribution": d.redistribution,
                    "attribution": d.attribution,
                    "source_revision": d.source_revision,
                }
                for d in load_descriptors().values()
            ],
            "imported": imported,
        }

    @app.get("/api/v1/tools")
    def tools() -> dict[str, Any]:
        return inventory(engine.layout)

    @app.get("/api/v1/assessments/{assessment_id}/scans")
    def scans(assessment_id: str) -> dict[str, Any]:
        _check_id(assessment_id)
        conn = engine.conn()
        try:
            repo.get_assessment(conn, assessment_id)
            return {"scanner_runs": findings_document(conn, assessment_id)["scanner_runs"]}
        finally:
            conn.close()

    @app.get("/api/v1/assessments/{assessment_id}/findings", response_model=None)
    def findings(
        assessment_id: str, fmt: Annotated[Literal["json", "sarif"], Query(alias="format")] = "json"
    ) -> Response:
        _check_id(assessment_id)
        conn = engine.conn()
        try:
            repo.get_assessment(conn, assessment_id)
            doc = findings_document(conn, assessment_id)
        finally:
            conn.close()
        body = to_sarif(doc) if fmt == "sarif" else doc
        return Response(canonical_json(body) + "\n", media_type="application/json")

    @app.get("/api/v1/assessments/{assessment_id}/coverage", response_model=None)
    def coverage(
        assessment_id: str,
        catalog: str,
        fmt: Annotated[Literal["json", "csv"], Query(alias="format")] = "json",
        max_level: int | None = None,
    ) -> Response:
        _check_id(assessment_id)
        if not re.fullmatch(CATALOG_ID_RE, catalog) or (max_level is not None and max_level not in (1, 2, 3)):
            raise ValidationFailed("invalid catalog id or level")
        conn = engine.conn()
        try:
            cov = assessment_coverage(
                CatalogStore(engine.layout.state_dir), conn, assessment_id, catalog, max_level=max_level
            )
        finally:
            conn.close()
        if fmt == "csv":
            return Response(
                coverage_csv(cov.matrix),
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="coverage-{assessment_id}-{catalog}.csv"'},
            )
        return Response(coverage_json(cov.matrix, cov.binding), media_type="application/json")

    # ------------------------------------------------------------------ AI sessions (M4)
    # Read-only views plus stop. Starting, approving, running, exporting and importing stay CLI-only in M4:
    # they disclose target material or record owner decisions, which the console does not yet support.
    @app.get("/api/v1/assessments/{assessment_id}/ai/sessions")
    def ai_sessions(assessment_id: str) -> dict[str, Any]:
        _check_id(assessment_id)
        return {"sessions": ai_session.list_sessions(engine, assessment_id)}

    @app.get("/api/v1/ai/sessions/{session_id}")
    def ai_status(session_id: str) -> dict[str, Any]:
        _check_session_id(session_id)
        return ai_session.session_status(engine, session_id)

    @app.get("/api/v1/ai/sessions/{session_id}/findings")
    def ai_findings(session_id: str) -> dict[str, Any]:
        _check_session_id(session_id)
        conn = engine.conn()
        try:
            ai_session._session(conn, session_id)
            return {"session_id": session_id, "findings": list_ai_findings(conn, session_id)}
        finally:
            conn.close()

    @app.get("/api/v1/ai/sessions/{session_id}/manifest")
    def ai_manifest(session_id: str) -> dict[str, Any]:
        _check_session_id(session_id)
        return ai_session.manifest_document(engine, session_id)

    @app.get("/api/v1/ai/ledger")
    def ai_ledger(session: str | None = None) -> dict[str, Any]:
        if session is not None:
            _check_session_id(session)
        conn = engine.conn()
        try:
            return ai_billing.ledger_summary(conn, session_id=session)
        finally:
            conn.close()

    @app.post("/api/v1/ai/sessions/{session_id}/stop")
    def ai_stop(session_id: str, request: Request) -> dict[str, Any]:
        _check_session_id(session_id)
        return ai_session.stop_session(engine, session_id, actor=_actor(request))

    # ------------------------------------------------------------------ dynamic sessions and approvals (M5)
    @app.get("/api/v1/dynamic/sessions")
    def dynamic_sessions(assessment: str | None = None) -> dict[str, Any]:
        if assessment is not None:
            _check_id(assessment)
        return {"sessions": dyn_session.list_sessions(engine, assessment)}

    @app.get("/api/v1/dynamic/sessions/{session_id}")
    def dynamic_status(session_id: str) -> dict[str, Any]:
        _check_prefixed(session_id, "dyn")
        return dyn_session.status(engine, session_id)

    @app.post("/api/v1/dynamic/sessions/{session_id}/stop")
    def dynamic_stop(session_id: str, request: Request) -> dict[str, Any]:
        _check_prefixed(session_id, "dyn")
        return dyn_session.stop_session(engine, session_id, actor=_actor(request))

    @app.get("/api/v1/approvals")
    def approvals(session: str | None = None, state: str | None = None) -> dict[str, Any]:
        if session is not None:
            _check_prefixed(session, "dyn")
        if state is not None and not re.fullmatch(r"[A-Z_]{3,30}", state):
            raise ValidationFailed("invalid state filter")
        conn = engine.conn()
        try:
            return {"approvals": dyn_approvals.list_requests(conn, session_id=session, state=state)}
        finally:
            conn.close()

    @app.post("/api/v1/approvals/{approval_id}/decision")
    def approval_decision(approval_id: str, body: DecisionBody, request: Request) -> dict[str, Any]:
        _check_prefixed(approval_id, "apr")
        p = _principal(request)
        if p is None:
            raise AuthorizationDenied("approval decisions require an authenticated owner channel")
        channel = "console_session" if p.kind == "session" else "cli_tty"
        return dyn_session.decide_approval(
            engine,
            approval_id,
            body.decision,
            channel=channel,
            principal_id=p.id,
            confirm=body.confirm,
            note=body.note,
            actor=_actor(request),
        )

    from safe_framework.service.console_api import register as register_console_api

    register_console_api(app, engine, actor=_actor, port=settings.port)
    from safe_framework.service.governance_api import register as register_governance_api

    register_governance_api(app, engine, actor=_actor)

    # ------------------------------------------------------------------ SAFE Console (static export; last route)
    @app.api_route("/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    def console(path: str) -> Response:  # HEAD: the client router probes page existence before prefetching
        return console_file(path)

    return SecurityGateway(app, settings, engine.conn)


def _not_found() -> JSONResponse:
    return JSONResponse({"error": {"code": "not_found", "message": "not found"}}, status_code=404)


def script_hashes(file: Path) -> str:
    """CSP source list for the export's inline bootstrap scripts (exact SHA-256; no 'unsafe-inline')."""
    import base64
    import hashlib

    st = file.stat()
    key = (str(file), st.st_mtime_ns, st.st_size)
    if key not in _hash_cache:
        hashes = {
            "'sha256-" + base64.b64encode(hashlib.sha256(m.group(1)).digest()).decode() + "'"
            for m in _INLINE_SCRIPT.finditer(file.read_bytes())
            if m.group(1)
        }
        _hash_cache[key] = " ".join(sorted(hashes))
    return _hash_cache[key]


def console_file(path: str, root: Path | None = None) -> Response:
    """Serve one file of the static export: allowlisted characters and extensions, no traversal, no links."""
    base = root or CONSOLE_DIR
    if path.startswith(("api/", "auth/", "static/")) or path in ("api", "auth"):
        return _not_found()
    rel = path or "index.html"
    if not _CONSOLE_PATH.fullmatch(rel) or any(seg in (".", "..") for seg in rel.split("/")) or len(rel) > 200:
        return _not_found()
    if "." not in rel.rsplit("/", 1)[-1]:
        rel += ".html"  # page routes (/new → new.html)
    ext = "." + rel.rsplit(".", 1)[-1]
    if ext not in CONSOLE_TYPES:
        return _not_found()
    if not base.is_dir():
        return JSONResponse(
            {"error": {"code": "console_not_built", "message": "console assets are not installed"}}, status_code=503
        )
    root_res = base.resolve()
    try:
        real = (root_res / rel).resolve(strict=True)
    except (OSError, RuntimeError):
        return _not_found()
    # the resolved path must be exactly the requested one inside the export: no symlink anywhere, no escape
    if real != root_res / rel or root_res not in real.parents or not real.is_file():
        return _not_found()
    headers: dict[str, str] = {}
    if ext == ".html":
        headers["x-safe-csp-script-hashes"] = script_hashes(real)
    return FileResponse(real, media_type=CONSOLE_TYPES[ext], headers=headers)


def _check_prefixed(value: str, prefix: str) -> None:
    if not re.fullmatch(rf"{prefix}_[0-9a-f]{{20}}", value):
        raise ValidationFailed("invalid identifier")


def _check_session_id(session_id: str) -> None:
    if not re.fullmatch(r"ais_[0-9a-f]{20}", session_id):
        raise ValidationFailed("invalid AI session id")


def _check_id(assessment_id: str) -> None:
    if not (assessment_id.startswith("asm_") and len(assessment_id) <= 40 and assessment_id[4:].isalnum()):
        raise ValidationFailed("invalid assessment id")


def _sse(engine: Engine, request: Request, assessment_id: str | None, after: int) -> StreamingResponse:
    """Authenticated SSE with replay from the durable event log (``Last-Event-ID``)."""
    last_id = request.headers.get("last-event-id")
    start = after
    if last_id is not None and last_id.isdigit():
        start = max(start, int(last_id))
    poll = engine.config.service.sse_poll_seconds
    keepalive = engine.config.service.sse_keepalive_seconds
    principal = _principal(request)
    idle_hours = engine.config.service.session_idle_hours

    async def gen() -> AsyncIterator[bytes]:
        cursor = start
        last_send = time.monotonic()
        last_auth = time.monotonic()
        yield b"retry: 2000\n\n"
        while True:
            if await request.is_disconnected():
                return  # client went away; the assessment is unaffected (separate runner process)
            if principal is not None and principal.kind == "session" and time.monotonic() - last_auth > 30:
                last_auth = time.monotonic()
                if not await asyncio.to_thread(_session_still_valid, engine, principal.id, idle_hours):
                    yield b"event: session_expired\ndata: {}\n\n"
                    return
            batch = await asyncio.to_thread(_fetch, engine, assessment_id, cursor)
            for ev in batch:
                cursor = ev["seq"]
                data = json.dumps(ev, separators=(",", ":"))
                yield f"id: {ev['seq']}\nevent: {ev['type']}\ndata: {data}\n\n".encode()
                last_send = time.monotonic()
            if time.monotonic() - last_send > keepalive:
                yield b": keepalive\n\n"
                last_send = time.monotonic()
            await asyncio.sleep(poll)

    return StreamingResponse(
        gen(), media_type="text/event-stream", headers={"cache-control": "no-store", "x-accel-buffering": "no"}
    )


def _fetch(engine: Engine, assessment_id: str | None, after: int) -> list[dict[str, Any]]:
    conn = engine.conn()
    try:
        return repo.list_events(conn, assessment_id, after=after, limit=200)
    finally:
        conn.close()


def _session_still_valid(engine: Engine, session_id: str, _idle_hours: float) -> bool:
    from safe_framework.timeutil import parse_iso, utcnow

    conn = engine.conn()
    try:
        row = conn.execute("SELECT expires_at, revoked FROM sessions WHERE id=?", (session_id,)).fetchone()
        return row is not None and not row["revoked"] and parse_iso(row["expires_at"]) > utcnow()
    finally:
        conn.close()
