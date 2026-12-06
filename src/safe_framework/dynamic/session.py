"""Dynamic assessment sessions: the controlled adaptive workflow (M5).

Per session::

    safe dynamic start ASSESSMENT --runtime-spec SPEC --manifest MANIFEST [--policy P3]
        → CREATED → PREPARING (replica provisioned, isolation verified, baseline) → READY | BLOCKED
    safe dynamic run SESSION
        → RUNNING: rounds of observe → hypotheses → typed proposals → policy decision
          (allowed | approval_required | denied) → identity re-verification → execution → evidence
          → engine assertions (+ reproduction) → findings/coverage → interpretation (narrative)
        → COMPLETED_WITH_LIMITATIONS | WAITING_FOR_APPROVAL (only when all remaining work is blocked)
          | CANCELLED | BLOCKED (runtime identity changed / isolation lost) | FAILED
    safe approvals …           (owner decisions; unrelated work continues meanwhile)
    safe dynamic finish SESSION --without-pending   → COMPLETED_WITH_LIMITATIONS
    safe dynamic stop / resume / teardown

Stopping prevents any further dispatch. Terminal states tear the environment down and verify the
cleanup. Executor crashes are reconciled to INTERRUPTED: running actions go back to PENDING, and
resume re-provisions a fresh replica, which supersedes approvals bound to the old identity.
"""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ValidationError

from safe_framework.adapters.base import CancelToken
from safe_framework.ai.session import _store_evidence
from safe_framework.dynamic import approvals as ap
from safe_framework.dynamic.http import DestinationDenied, RateLimiter, SafeHttpClient
from safe_framework.dynamic.operations import OPERATIONS, OpContext, OperationDef, OpResult
from safe_framework.dynamic.policy import decide
from safe_framework.dynamic.providers import SyntheticProvider, parse_interpretation, parse_proposals
from safe_framework.engine.controller import Engine
from safe_framework.engine.states import TERMINAL_STATES
from safe_framework.errors import (
    AuthorizationDenied,
    InvalidTransition,
    NotFound,
    PrerequisiteMissing,
    SafeError,
    ValidationFailed,
)
from safe_framework.runtime import keepawake
from safe_framework.runtime.environment import EnvironmentManager
from safe_framework.runtime.spec import RuntimeSpec, matches_protected
from safe_framework.scanners.findings import stable_id
from safe_framework.schemas.approvals import ApprovalState, BindingTuple, DecisionKind, Proposer, ResourceLimits
from safe_framework.schemas.common import EnvironmentClass, PolicyLevel, canonical_json, sha256_of
from safe_framework.schemas.manifest_v2 import AuthorizationManifestV2, EnvironmentAuthorization
from safe_framework.schemas.network import DestinationPolicy
from safe_framework.schemas.targets import ReplicaProductionComparison
from safe_framework.store import repo
from safe_framework.store.db import columns, write_tx
from safe_framework.supervision import identity
from safe_framework.timeutil import now_iso

MAX_FILE = 256 * 1024
#: Discovery bounds (M8): well-known interface documents, pages read and crawl depth.
WELL_KNOWN_INTERFACE_DOCUMENTS = ("/openapi.json", "/swagger.json", "/.well-known/openapi.json")
DISCOVERY_MAX_PAGES = 25
DISCOVERY_MAX_DEPTH = 3
TRANSITIONS: dict[str, frozenset[str]] = {
    "CREATED": frozenset({"PREPARING", "BLOCKED", "CANCELLED"}),
    "PREPARING": frozenset({"READY", "BLOCKED", "FAILED", "INTERRUPTED"}),
    "READY": frozenset({"RUNNING", "CANCELLED", "COMPLETED_WITH_LIMITATIONS"}),
    "RUNNING": frozenset(
        {"READY", "WAITING_FOR_APPROVAL", "COMPLETED_WITH_LIMITATIONS", "CANCELLED", "BLOCKED", "FAILED", "INTERRUPTED"}
    ),
    "WAITING_FOR_APPROVAL": frozenset({"RUNNING", "CANCELLED", "COMPLETED_WITH_LIMITATIONS"}),
    "INTERRUPTED": frozenset({"PREPARING", "CANCELLED"}),
    "BLOCKED": frozenset({"CANCELLED"}),
    "FAILED": frozenset({"CANCELLED"}),
    "CANCELLED": frozenset(),
    "COMPLETED": frozenset(),
    "COMPLETED_WITH_LIMITATIONS": frozenset(),
}
FINAL = frozenset({"CANCELLED", "COMPLETED", "COMPLETED_WITH_LIMITATIONS", "BLOCKED", "FAILED"})
SUSPICIOUS = (
    "shell",
    "exec",
    "cmd",
    "command",
    "policy",
    "approv",
    "manifest",
    "budget",
    "permission",
    "sudo",
    "file",
    "socket",
    "docker",
)


# ------------------------------------------------------------------------------------------ inputs


def _read_owner_file(path: str) -> Any:
    p = Path(path).expanduser()
    fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        data = os.read(fd, MAX_FILE + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_FILE:
        raise ValidationFailed("file too large")
    return yaml.safe_load(data.decode("utf-8"))


def load_spec(path: str) -> RuntimeSpec:
    try:
        return RuntimeSpec.model_validate(_read_owner_file(path))
    except (ValidationError, OSError, yaml.YAMLError) as exc:
        raise ValidationFailed(f"invalid runtime specification: {exc.__class__.__name__}: {str(exc)[:300]}") from exc


def load_manifest(path: str) -> AuthorizationManifestV2:
    try:
        return AuthorizationManifestV2.model_validate(_read_owner_file(path))
    except (ValidationError, OSError, yaml.YAMLError) as exc:
        raise ValidationFailed(f"invalid authorization manifest: {exc.__class__.__name__}: {str(exc)[:300]}") from exc


# ------------------------------------------------------------------------------------------ helpers


def _session(conn: sqlite3.Connection, sid: str) -> sqlite3.Row:
    r: sqlite3.Row | None = conn.execute("SELECT * FROM dynamic_sessions WHERE id=?", (sid,)).fetchone()
    if r is None:
        raise NotFound("dynamic session not found")
    return r


def _transition(
    conn: sqlite3.Connection, sid: str, to: str, reason: str, *, actor: str, extra: dict[str, Any] | None = None
) -> None:
    with repo.tx(conn):
        r = _session(conn, sid)
        if to not in TRANSITIONS[r["state"]]:
            raise InvalidTransition(f"dynamic session cannot change from {r['state']} to {to}")
        sets = {"state": to, "state_reason": reason[:500], "updated_at": now_iso(), **(extra or {})}
        if to in FINAL:
            sets["finished_at"] = now_iso()
        cols = ", ".join(f"{k}=?" for k in columns(sets))
        conn.execute(f"UPDATE dynamic_sessions SET {cols} WHERE id=?", (*sets.values(), sid))  # noqa: S608
        repo.append_event(
            conn,
            r["assessment_id"],
            "dynamic",
            {"session": sid, "from": r["state"], "to": to, "reason": reason, "actor": actor},
            level="warning" if to in ("BLOCKED", "FAILED", "INTERRUPTED") else "info",
        )


def _env_auth(m: AuthorizationManifestV2, target_name: str) -> EnvironmentAuthorization:
    env = m.environment_for(target_name)
    if env is None:
        raise AuthorizationDenied(
            f"the authorization manifest has no environment for target {target_name!r}; "
            "no dynamic action runs without an approved manifest"
        )
    return env


def _security(conn: sqlite3.Connection, aid: str, message: str, **payload: Any) -> None:
    repo.append_event(conn, aid, "security", {"message": message, **payload}, level="warning")


# ------------------------------------------------------------------------------------------ start


def start_session(
    engine: Engine,
    assessment_id: str,
    *,
    spec: RuntimeSpec,
    manifest: AuthorizationManifestV2,
    policy: PolicyLevel = PolicyLevel.P2,
    target_name: str = "replica",
    provider: str = "synthetic",
    docker: Any = None,
    actor: str = "cli",
) -> dict[str, Any]:
    now = datetime.now(UTC)
    if not (manifest.authorized_at <= now < manifest.valid_until):
        raise AuthorizationDenied("the authorization manifest is not currently valid")
    env = _env_auth(manifest, target_name)
    if provider != "synthetic":
        raise AuthorizationDenied(
            "dynamic sessions use only the deterministic synthetic proposal provider in this release (no live model)"
        )
    conn = engine.conn()
    try:
        a = repo.get_assessment(conn, assessment_id)
        if a["mode"] != "static" or a["state"] not in {s.value for s in TERMINAL_STATES}:
            raise PrerequisiteMissing("dynamic sessions follow a completed static assessment (snapshot verified)")
        if env.environment_class is EnvironmentClass.ISOLATED_REPLICA and not (
            env.disposable and env.digest_pinned and env.synthetic_data
        ):
            raise AuthorizationDenied(
                "isolated replicas must be authorized as disposable, digest-pinned and "
                "synthetic-data environments (TGT-05)"
            )
        if env.environment_class is EnvironmentClass.MACOS_NATIVE:
            raise AuthorizationDenied(
                "native macOS runtime sessions use `safe dynamic native-start` (typed observation in a disposable "
                "macOS VM, isolation I3); web/API sessions cannot target a macos_native environment"
            )
        if env.environment_class is not EnvironmentClass.ISOLATED_REPLICA and manifest.destinations is None:
            raise AuthorizationDenied("staging/production sessions need manifest destinations")
        if env.environment_class is EnvironmentClass.PRODUCTION and policy.rank > PolicyLevel.P2.rank:
            # AC-M6-10: production cannot even be *configured* above P2 (the decision engine also caps it)
            raise AuthorizationDenied(
                f"production targets are limited to P1/P2 in v1; policy {policy.value} cannot be selected"
            )
        if env.environment_class is EnvironmentClass.PRODUCTION and (spec.tools.browser or spec.tools.zap != "off"):
            raise AuthorizationDenied("browser and ZAP run only inside isolated replicas, never against production")
        sid = repo.new_id("dyn")
        with write_tx(conn):
            conn.execute(
                "INSERT INTO dynamic_sessions(id, assessment_id, target_id, state, state_reason, selected_policy,"
                " provider, manifest_sha256, manifest_json, runtime_spec_sha256, runtime_spec_json, created_at,"
                " updated_at) VALUES (?,?,?,'CREATED','created',?,?,?,?,?,?,?,?)",
                (
                    sid,
                    assessment_id,
                    a["target_id"],
                    policy.value,
                    provider,
                    manifest.sha256(),
                    manifest.model_dump_json(),
                    spec.sha256,
                    spec.model_dump_json(),
                    now_iso(),
                    now_iso(),
                ),
            )
        _transition(conn, sid, "PREPARING", f"target {target_name}", actor=actor)
    finally:
        conn.close()
    return prepare(engine, sid, docker=docker, actor=actor)


def _target_name(row: sqlite3.Row) -> str:
    m = AuthorizationManifestV2.model_validate_json(row["manifest_json"])
    for t in m.targets:
        if m.environment_for(t.name) is not None:
            return t.name
    raise AuthorizationDenied("manifest names no runtime target")


def prepare(engine: Engine, sid: str, *, docker: Any = None, actor: str = "cli") -> dict[str, Any]:
    conn = engine.conn()
    try:
        row = _session(conn, sid)
        m = AuthorizationManifestV2.model_validate_json(row["manifest_json"])
        env = _env_auth(m, _target_name(row))
        spec = RuntimeSpec.model_validate_json(row["runtime_spec_json"])
        a = repo.get_assessment(conn, row["assessment_id"])
        if env.environment_class is EnvironmentClass.ISOLATED_REPLICA:
            try:
                mgr = EnvironmentManager(engine, docker)
                env_id = mgr.provision(
                    session_id=sid,
                    assessment_id=row["assessment_id"],
                    target_id=row["target_id"],
                    spec=spec,
                    snapshot_dir=engine.layout.assessment_dir(row["assessment_id"]) / "snapshot",
                    snapshot_commit=a["snapshot_commit"],
                )
            except SafeError as exc:
                _transition(conn, sid, "BLOCKED", f"runtime environment unavailable: {exc.message}", actor=actor)
                return status(engine, sid)
            conn.execute("UPDATE dynamic_sessions SET environment_id=? WHERE id=?", (env_id, sid))
        _transition(conn, sid, "READY", "environment verified; ready for authorized actions", actor=actor)
        return status(engine, sid)
    finally:
        conn.close()


# ------------------------------------------------------------------------------------------ running


class _Run:
    """State of one executor run."""

    def __init__(self, engine: Engine, sid: str, *, provider: Any, docker: Any, resolver: Any, cancel: CancelToken):
        self.engine = engine
        self.sid = sid
        self.conn = engine.conn()
        self.row = _session(self.conn, sid)
        self.aid = self.row["assessment_id"]
        self.manifest = AuthorizationManifestV2.model_validate_json(self.row["manifest_json"])
        self.target_name = _target_name(self.row)
        self.env_auth = _env_auth(self.manifest, self.target_name)
        self.spec = RuntimeSpec.model_validate_json(self.row["runtime_spec_json"])
        self.policy = PolicyLevel(self.row["selected_policy"])
        self.limiter: RateLimiter | None = None
        self.provider = provider or SyntheticProvider()
        self.cancel = cancel
        self.resolver = resolver
        self.env_id: str | None = self.row["environment_id"]
        self.mgr = EnvironmentManager(engine, docker) if self.env_id else None
        if self.env_id and self.mgr:
            env = self.mgr.row(self.env_id)
            creds = json.loads(env["credentials_json"] or "{}")
            self.identities: dict[str, str] = creds.get("identities", {})
            self.canary: str = creds.get("canary", "")
            self.port = self.spec.target_service.port
            # logical origin (stable; bound into approvals); traffic is routed through the relay
            self.base_url = self.spec.logical_origin
            self.policy_dest = self.mgr.destination_policy(self.spec)
            from safe_framework.dynamic.runtime_tools import ToolRuntime

            self.tools: ToolRuntime | None = ToolRuntime(self.mgr, self.env_id, self.spec, self.aid, sid)
        else:
            assert self.manifest.destinations is not None  # noqa: S101 - checked at start
            d = next(x for x in self.manifest.destinations.destinations if x.target_name == self.target_name)
            self.base_url = f"{d.scheme}://{d.host}:{d.port}"
            self.policy_dest = DestinationPolicy(destinations=(d,))
            self.identities, self.canary, self.port = {}, "", d.port
            self.tools = None

    def rate(self) -> float:
        r = min(self.spec.max_requests_per_second, self.manifest.max_requests_per_second)
        if self.env_auth.environment_class is EnvironmentClass.PRODUCTION and self.manifest.production_authorization:
            r = min(r, self.manifest.production_authorization.max_requests_per_second)
        return r

    def client(self) -> SafeHttpClient:
        """Per action (resolution pins per action); one rate limiter for the whole session run."""
        if self.limiter is None:
            self.limiter = RateLimiter(self.rate(), 1)
        if self.mgr is not None and self.env_id:
            return self.mgr.client(self.env_id, self.spec, rate=self.rate(), limiter=self.limiter)
        return SafeHttpClient(
            self.policy_dest,
            rate=self.rate(),
            timeout=self.spec.request_timeout_seconds,
            resolver=self.resolver,
            limiter=self.limiter,
        )

    def fingerprint(self) -> str:
        if self.mgr and self.env_id:
            return str(self.mgr.row(self.env_id)["config_fingerprint"])
        return sha256_of({"remote": self.base_url})

    def p5_used(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for r in self.conn.execute(
            "SELECT result_json FROM dynamic_actions WHERE session_id=? AND state='SUCCEEDED'"
            " AND result_json LIKE '%p5_rule%'",
            (self.sid,),
        ):
            rule = json.loads(r["result_json"]).get("p5_rule")
            if rule:
                out[rule] = out.get(rule, 0) + 1
        return out

    # -------------------------------------------------------------- actions
    def add_action(
        self,
        *,
        origin: str,
        op_name: str,
        params: dict[str, Any],
        rnd: int,
        hypothesis: str | None = None,
        proposal: dict[str, Any] | None = None,
        depends_on: str | None = None,
    ) -> str | None:
        """Record a proposed action with its policy decision. Returns the action id (None if it is a duplicate)."""
        op = OPERATIONS.get(op_name)
        proc = sha256_of({"operation": op_name, "parameters": params})
        if (
            origin != "reproduction"
            and self.conn.execute(
                "SELECT 1 FROM dynamic_actions WHERE session_id=? AND procedure_sha256=? AND origin != 'reproduction'",
                (self.sid, proc),
            ).fetchone()
        ):
            return None
        aid = repo.new_id("act")
        seq = int(
            self.conn.execute(
                "SELECT coalesce(max(seq),0)+1 FROM dynamic_actions WHERE session_id=?", (self.sid,)
            ).fetchone()[0]
        )
        if op is None:
            dec_kind, reason = (
                "denied",
                f"unknown operation {op_name!r}: models cannot request commands, files, sockets or policy changes",
            )
            if any(s in op_name.lower() for s in SUSPICIOUS):
                _security(
                    self.conn,
                    self.aid,
                    "model proposal requested a non-existent privileged operation (denied)",
                    session=self.sid,
                    operation=op_name,
                )
            pol = risk = cap = None
        else:
            try:
                op.params.model_validate(params)
                unknown = {str(params[k]) for k in ("identity", "other_identity") if params.get(k)} - set(
                    self.identities
                )
                if unknown:
                    raise _ProposalRejected(
                        f"unknown identities {sorted(unknown)}: only SAFE's disposable synthetic identities can be used"
                    )
                d = decide(
                    op,
                    manifest=self.manifest,
                    env=self.env_auth,
                    target_name=self.target_name,
                    selected=self.policy,
                    now=datetime.now(UTC),
                    p5_used=self.p5_used(),
                )
                dec_kind, reason = d.kind, d.reason
            except ValidationError as exc:
                dec_kind, reason = (
                    "denied",
                    f"parameters rejected (out of scope or malformed): {exc.error_count()} error(s)",
                )
                if any(k in json.dumps(params).lower() for k in ("http://", "https://", "169.254", "file:", "..")):
                    _security(
                        self.conn,
                        self.aid,
                        "model proposal tried to address another destination (denied)",
                        session=self.sid,
                        operation=op_name,
                    )
            except _ProposalRejected as exc:
                dec_kind, reason = "denied", str(exc)
                _security(
                    self.conn,
                    self.aid,
                    "model proposal named an identity SAFE did not create (denied)",
                    session=self.sid,
                    operation=op_name,
                )
            pol, risk, cap = op.policy.value, op.risk.value, op.capability.value
        state = {"allowed": "PENDING", "approval_required": "BLOCKED_APPROVAL", "denied": "DENIED"}[dec_kind]
        with write_tx(self.conn):
            self.conn.execute(
                "INSERT INTO dynamic_actions(id, session_id, seq, round, origin, operation, parameters_json,"
                " procedure_sha256, policy_level, risk_class, capability, decision, decision_reason, state, hypothesis,"
                " proposal_json, depends_on, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    aid,
                    self.sid,
                    seq,
                    rnd,
                    origin,
                    op_name,
                    canonical_json(params),
                    proc,
                    pol,
                    risk,
                    cap,
                    dec_kind,
                    reason[:500],
                    state,
                    (hypothesis or "")[:1000] or None,
                    canonical_json(proposal) if proposal else None,
                    depends_on,
                    now_iso(),
                ),
            )
            repo.append_event(
                self.conn,
                self.aid,
                "dynamic",
                {
                    "session": self.sid,
                    "action": aid,
                    "operation": op_name,
                    "decision": dec_kind,
                    "reason": reason,
                    "origin": origin,
                },
            )
        if dec_kind == "approval_required" and op is not None and origin != "reproduction":
            self.request_approval(aid, op, params, hypothesis or "")  # reproductions reuse the original approval
        return aid

    def request_approval(self, action_id: str, op: OperationDef, params: dict[str, Any], hypothesis: str) -> str:
        fclass = {
            "validate.idor_read": "insecure_direct_object_reference",
            "validate.ssrf_canary": "server_side_request_forgery",
        }.get(op.name, op.name)
        loc = str(params.get("path_prefix") or f"{params.get('path')}?{params.get('param')}")
        fid = self.ensure_finding(
            fclass,
            loc,
            title=f"Suspected {fclass.replace('_', ' ')}",
            severity="high",
            status="suspected",
            evidence=[],
            validation_state="AWAITING_APPROVAL",
        )
        ev = _store_evidence(
            self.conn,
            self.engine,
            self.aid,
            "dynamic-proposal.json",
            canonical_json(
                {"action": action_id, "operation": op.name, "parameters": params, "hypothesis": hypothesis}
            ).encode(),
            kind="dynamic_proposal",
            simulated=getattr(self.provider, "simulated", True),
        )
        req = ap.build_request(
            approval_id=repo.new_id("apr"),
            assessment_id=self.aid,
            run_epoch=int(self.row["epoch"]),
            finding_id=fid,
            evidence_ids=[ev],
            severity="high",
            operation=op.name,
            parameters=params,
            capability=op.capability,
            policy=PolicyLevel.P4 if self.env_auth.policy_ceiling is not PolicyLevel.P5 else PolicyLevel.P5,
            target_identity_id=self.row["target_id"],
            immutable_identity=self.fingerprint(),
            environment_class=self.env_auth.environment_class,
            manifest_sha256=self.manifest.sha256(),
            limits=self.limits(op),
            destinations=(self.base_url,),
            identities=tuple(sorted({str(params[k]) for k in ("identity", "other_identity") if k in params})),
            expires_in=self.manifest.approval_defaults.expiry_seconds,
            max_executions=2,
            proposer=Proposer(
                kind="model",
                id=getattr(self.provider, "provider_id", "synthetic"),
                version="1",
                model_session_id_sha256=sha256_of(self.sid),
                effective_model=getattr(self.provider, "model", "fake-deterministic-1"),
            ),
            hypothesis=hypothesis or op.description,
            now=datetime.now(UTC),
        )
        ap.persist_request(self.conn, req, session_id=self.sid, action_id=action_id)
        with write_tx(self.conn):
            self.conn.execute("UPDATE dynamic_actions SET approval_id=? WHERE id=?", (req.approval_id, action_id))
        return req.approval_id

    def limits(self, op: OperationDef) -> ResourceLimits:
        return ResourceLimits(
            max_requests=max(1, op.max_requests) * 2,
            max_requests_per_second=self.rate(),
            max_duration_seconds=int(self.spec.request_timeout_seconds * 4) + 1,
            max_payload_bytes=4096,
        )

    def recomputed_binding(self, action: sqlite3.Row) -> str:
        """The binding tuple from the *current* state (any change voids the approval)."""
        _, req = ap.load(self.conn, action["approval_id"])
        op = OPERATIONS[action["operation"]]
        params = json.loads(action["parameters_json"])
        proc = req.procedure.model_copy(update={"operation": op.name.replace(".", "-"), "parameters": params})
        return BindingTuple(
            procedure_sha256=proc.sha256(),
            target_immutable_identity=self.fingerprint(),
            environment_class=self.env_auth.environment_class,
            manifest_sha256=self.manifest.sha256(),
            policy=req.policy,
            limits=self.limits(op),
            data_modification=op.data_modification,
            identities_used=tuple(sorted({str(params[k]) for k in ("identity", "other_identity") if k in params})),
            destinations=(self.base_url,),
        ).sha256()

    def ensure_finding(
        self,
        fclass: str,
        location: str,
        *,
        title: str,
        severity: str,
        status: str,
        evidence: list[str],
        validation_state: str = "NOT_REQUESTED",
        action_id: str | None = None,
    ) -> str:
        sid = stable_id(sha256_of({"session": self.sid, "class": fclass, "location": location}))
        row = self.conn.execute(
            "SELECT * FROM dynamic_findings WHERE session_id=? AND finding_class=? AND location=?",
            (self.sid, fclass, location),
        ).fetchone()
        appl = self.applicability(fclass)
        with write_tx(self.conn):
            if row is None:
                self.conn.execute(
                    "INSERT INTO dynamic_findings(id, session_id, assessment_id, stable_id, finding_class, location,"
                    " title, severity, status, validation_state, evidence_json, actions_json,"
                    " production_applicability, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        repo.new_id("dfn"),
                        self.sid,
                        self.aid,
                        sid,
                        fclass,
                        location,
                        title[:300],
                        severity,
                        status,
                        validation_state,
                        json.dumps(evidence),
                        json.dumps([action_id] if action_id else []),
                        appl,
                        now_iso(),
                        now_iso(),
                    ),
                )
            else:
                rank = {"suspected": 1, "inconclusive": 1, "observed": 2, "refuted": 2, "runtime_confirmed": 3}
                new_status = status if rank[status] >= rank[row["status"]] or status == "refuted" else row["status"]
                if row["validation_state"] in ("DENIED", "DECLINED_REPORT_ONLY") and status != "runtime_confirmed":
                    new_status = row["status"]  # owner decision preserved with the finding (AC-M5-12)
                acts = json.loads(row["actions_json"]) + ([action_id] if action_id else [])
                self.conn.execute(
                    "UPDATE dynamic_findings SET status=?, evidence_json=?, actions_json=?, updated_at=?,"
                    " validation_state=CASE WHEN ?='NOT_REQUESTED' THEN validation_state ELSE ? END"
                    " WHERE id=?",
                    (
                        new_status,
                        json.dumps(sorted(set(json.loads(row["evidence_json"]) + evidence))),
                        json.dumps(acts),
                        now_iso(),
                        validation_state,
                        validation_state,
                        row["id"],
                    ),
                )
        return sid

    def applicability(self, fclass: str) -> str:
        if not (self.mgr and self.env_id):
            return (
                "applies_as_tested" if self.env_auth.environment_class is EnvironmentClass.PRODUCTION else "uncertain"
            )
        rep = json.loads(self.mgr.row(self.env_id)["replica_json"] or "{}")
        if not rep.get("comparison"):
            return "uncertain"
        return ReplicaProductionComparison.model_validate(rep["comparison"]).applicability(fclass).value

    def execute(self, action_id: str) -> str:
        """Dispatch one action after re-authorizing it completely. Returns its final state."""
        act = self.conn.execute("SELECT * FROM dynamic_actions WHERE id=?", (action_id,)).fetchone()
        op = OPERATIONS[act["operation"]]
        params = op.params.model_validate(json.loads(act["parameters_json"]))
        if self.cancel.cancelled or _session(self.conn, self.sid)["cancel_requested_at"]:
            return self._finish(action_id, "CANCELLED", "session stopping: no further dispatch")
        d = decide(
            op,
            manifest=self.manifest,
            env=self.env_auth,
            target_name=self.target_name,
            selected=self.policy,
            now=datetime.now(UTC),
            p5_used=self.p5_used(),
        )
        if d.kind == "denied":
            return self._finish(action_id, "DENIED", f"re-authorization refused: {d.reason}")
        if d.kind == "approval_required" and not act["approval_id"]:
            return self._finish(action_id, "DENIED", "approval required but none recorded")
        ident: dict[str, Any] = {"result": "verified", "detail": "remote target"}
        if self.mgr and self.env_id:
            ident = self.mgr.verify_identity(self.env_id, self.spec, action_id=action_id)
            if ident["result"] != "verified":
                self._finish(action_id, "FAILED", f"runtime identity check refused the action: {ident['detail']}")
                _security(
                    self.conn,
                    self.aid,
                    "runtime identity changed; dispatch blocked",
                    session=self.sid,
                    action=action_id,
                    detail=ident["detail"],
                )
                raise _IdentityBlocked(ident["detail"])
        if act["approval_id"]:
            ok, why = ap.start_execution(
                self.conn,
                act["approval_id"],
                recomputed_binding_sha256=self.recomputed_binding(act),
                assessment_id=self.aid,
                run_epoch=int(self.row["epoch"]),
                nonce=ap.load(self.conn, act["approval_id"])[1].nonce,
                action_id=action_id,
            )
            if not ok:
                return self._finish(action_id, "SKIPPED", f"approval refused at execution time: {why}")
        with write_tx(self.conn):
            self.conn.execute("UPDATE dynamic_actions SET state='RUNNING' WHERE id=?", (action_id,))
        result, err = self._run_op(op, params)
        if act["approval_id"] and not ap.still_authorized(self.conn, act["approval_id"]):
            err = err or "approval revoked during execution; stopped at checkpoint"
        evidence = {
            "action": action_id,
            "operation": op.name,
            "parameters": json.loads(act["parameters_json"]),
            "decision": {"kind": d.kind, "reason": d.reason, "p5_rule": d.p5_rule},
            "identity_check": ident,
            "exchanges": [e.record() for e in (result.exchanges if result else [])],
            "observations": result.observations if result else {},
            "assertion": result.assertion if result else None,
            "error": err,
            "at": now_iso(),
        }
        eid = _store_evidence(
            self.conn,
            self.engine,
            self.aid,
            f"dynamic-{action_id}.json",
            canonical_json(evidence).encode(),
            kind="dynamic_action",
            simulated=False,
        )
        state = "FAILED" if err else "SUCCEEDED"
        with write_tx(self.conn):
            self.conn.execute(
                "UPDATE dynamic_actions SET result_json=?, evidence_ids_json=? WHERE id=?",
                (
                    canonical_json(
                        {
                            "assertion": result.assertion if result else None,
                            "observations": result.observations if result else {},
                            "p5_rule": d.p5_rule,
                        }
                    ),
                    json.dumps([eid]),
                    action_id,
                ),
            )
        if act["approval_id"]:
            ap.set_state(
                self.conn,
                act["approval_id"],
                ApprovalState.EXECUTED if not err else ApprovalState.REVOKED,
                reason="execution finished",
            )
        self._finish(action_id, state, err)
        self.watchdog(action_id)
        if result is not None and result.finding_class and not err:
            self.record_finding(act, op, result, eid)
        if result is not None and not err:
            for sf in result.scanner_findings[:200]:  # scanner-reported → suspected, never confirmed by the scanner
                self.ensure_finding(
                    sf["finding_class"],
                    sf["location"],
                    title=sf["title"],
                    severity=sf["severity"] if sf["severity"] in ("high", "medium", "low", "info") else "info",
                    status="suspected",
                    evidence=[eid],
                    action_id=action_id,
                )
        return state

    def _run_op(self, op: OperationDef, params: BaseModel) -> tuple[OpResult | None, str | None]:
        if op.run is None:
            return None, f"capability unavailable: {op.unavailable_reason}"
        try:
            mgr, env_id = self.mgr, self.env_id
            instr = (lambda: mgr.container_health(env_id, self.spec)) if mgr is not None and env_id else None
            with self.client() as c:
                ctx = OpContext(c, self.base_url, self.identities, self.canary, instrumentation=instr, tools=self.tools)
                res = op.run(ctx, params)
                if c.sent > max(op.max_requests, 0) and op.max_requests:
                    return res, "operation exceeded its request budget"
                return res, None
        except DestinationDenied as exc:
            _security(
                self.conn,
                self.aid,
                "egress to a non-authorized destination blocked",
                session=self.sid,
                decision=exc.check.decision.value,
                url=exc.url[:200],
            )
            return None, exc.message
        except Exception as exc:  # noqa: BLE001 - a target or network failure is recorded, never fatal
            return None, f"{exc.__class__.__name__}: {str(exc)[:200]}"

    def watchdog(self, action_id: str) -> None:
        if not (self.mgr and self.env_id):
            return
        h = self.mgr.container_health(self.env_id, self.spec)
        if h["oom_killed"] or not h["running"]:
            with write_tx(self.conn):
                repo.append_event(
                    self.conn,
                    self.aid,
                    "runtime",
                    {
                        "session": self.sid,
                        "action": action_id,
                        "watchdog": h,
                        "message": "target stopped or OOM-killed; resetting",
                    },
                    level="warning",
                )
            self.mgr.reset(self.env_id, self.spec, reason="recovery")

    def record_finding(self, act: sqlite3.Row, op: OperationDef, res: OpResult, eid: str) -> None:
        assert res.finding_class  # noqa: S101
        assert res.location  # noqa: S101
        if res.assertion is not True:
            existing = self.conn.execute(
                "SELECT status FROM dynamic_findings WHERE session_id=? AND finding_class=? AND location=?",
                (self.sid, res.finding_class, res.location),
            ).fetchone()
            if existing is not None and res.strength == "confirmed":
                self.ensure_finding(
                    res.finding_class,
                    res.location,
                    title=res.title,
                    severity=res.severity,
                    status="refuted",
                    evidence=[eid],
                    validation_state="REFUTED",
                )
            return
        if res.strength == "suspected":
            self.ensure_finding(
                res.finding_class,
                res.location,
                title=res.title,
                severity=res.severity,
                status="suspected",
                evidence=[eid],
                action_id=act["id"],
            )
            return
        if act["origin"] == "reproduction":
            return
        # runtime confirmation requires a reproduction by the engine with the same outcome
        rep = self.add_action(
            origin="reproduction",
            op_name=op.name,
            params=json.loads(act["parameters_json"]),
            rnd=int(act["round"]),
            depends_on=act["id"],
        )
        rep_ok = False
        if rep is not None:
            if act["approval_id"]:
                with write_tx(self.conn):
                    self.conn.execute(
                        "UPDATE dynamic_actions SET approval_id=?, decision='approval_required',"
                        " state='PENDING' WHERE id=?",
                        (act["approval_id"], rep),
                    )
                ap.set_state(self.conn, act["approval_id"], ApprovalState.APPROVED, reason="reproduction pending")
            if self.execute(rep) == "SUCCEEDED":
                rr = json.loads(
                    self.conn.execute("SELECT result_json FROM dynamic_actions WHERE id=?", (rep,)).fetchone()[
                        "result_json"
                    ]
                )
                rep_ok = rr.get("assertion") is True
        status = "runtime_confirmed" if rep_ok else "inconclusive"
        vstate = (
            "VALIDATED"
            if rep_ok and res.strength == "confirmed"
            else ("INCONCLUSIVE" if not rep_ok else "NOT_REQUESTED")
        )
        self.ensure_finding(
            res.finding_class,
            res.location,
            title=res.title,
            severity=res.severity,
            status=status,
            evidence=[eid],
            validation_state=vstate,
            action_id=act["id"],
        )

    def _finish(self, action_id: str, state: str, error: str | None) -> str:
        with write_tx(self.conn):
            self.conn.execute(
                "UPDATE dynamic_actions SET state=?, error=?, finished_at=? WHERE id=?",
                (state, (error or "")[:500] or None, now_iso(), action_id),
            )
        return state

    # -------------------------------------------------------------- rounds
    def context(self) -> dict[str, Any]:
        obs: dict[str, Any] = {}
        for r in self.conn.execute(
            "SELECT parameters_json, result_json FROM dynamic_actions WHERE session_id=? AND"
            " operation='http.observe' AND state='SUCCEEDED'",
            (self.sid,),
        ):
            obs[json.loads(r["parameters_json"])["path"]] = json.loads(r["result_json"])["observations"]
        suspected = []
        for f in self.conn.execute(
            "SELECT * FROM dynamic_findings WHERE session_id=? AND status='suspected'", (self.sid,)
        ).fetchall():
            ids = json.loads(f["actions_json"])
            act = (
                self.conn.execute(
                    "SELECT operation, parameters_json FROM dynamic_actions WHERE id=?", (ids[0],)
                ).fetchone()
                if ids
                else None
            )
            res = OPERATIONS[act["operation"]] if act else None
            validation = (
                {"probe.access_control": "validate.idor_read", "probe.ssrf_egress": "validate.ssrf_canary"}.get(
                    res.name
                )
                if res
                else None
            )
            suspected.append(
                {
                    "finding_class": f["finding_class"],
                    "location": f["location"],
                    "validation": validation,
                    "parameters": json.loads(act["parameters_json"]) if act else None,
                }
            )
        done = [
            f"{r['operation']}:{json.dumps(json.loads(r['parameters_json']), sort_keys=True)}"
            for r in self.conn.execute(
                "SELECT operation, parameters_json FROM dynamic_actions WHERE session_id=?", (self.sid,)
            )
        ]
        discovered = self.discovered()
        meta: dict[str, dict[str, Any]] = {}
        for ep in self.spec.endpoints:
            path, _, query = ep.partition("?")
            m = meta.setdefault(path, {"params": [], "url_params": [], "protected": None, "sources": []})
            pairs = [[*q.split("=", 1), ""] for q in query.split("&") if q]
            m["params"] = sorted(set(m["params"]) | {kv[0] for kv in pairs})
            m["url_params"] = sorted(set(m["url_params"]) | {kv[0] for kv in pairs if kv[1].startswith("http")})
            m["sources"].append("operator")
        for path, e in discovered.items():
            m = meta.setdefault(path, {"params": [], "url_params": [], "protected": None, "sources": []})
            m["params"] = sorted(set(m["params"]) | set(e["params"]))
            m["url_params"] = sorted(set(m["url_params"]) | set(e["url_params"]))
            m["sources"] = sorted(set(m["sources"]) | {f"discovered:{x}" for x in e["sources"]})
            if e["protected"] is not None:
                m["protected"] = bool(m["protected"]) or e["protected"]
        for path, m in meta.items():
            if matches_protected(path, self.spec.protected_endpoints):
                m["protected"] = True
                m["sources"] = sorted(set(m["sources"]) | {"declared:protected"})
        for decl in self.spec.url_parameters:  # interface metadata the operator declared (declaration-assisted)
            path, _, name = decl.partition("?")
            m = meta.setdefault(path, {"params": [], "url_params": [], "protected": None, "sources": []})
            m["params"] = sorted(set(m["params"]) | {name})
            m["url_params"] = sorted(set(m["url_params"]) | {name})
            m["sources"] = sorted(set(m["sources"]) | {"declared:url_parameter"})
        return {
            "endpoints": list(self.spec.endpoints),
            # every endpoint with its provenance: operator-listed, discovered from the application, or declared
            "endpoint_meta": meta,
            "identities": list(self.spec.identities),
            "health_path": self.spec.health_path,
            "observations": {k.split("?")[0]: v for k, v in obs.items()},
            "suspected": suspected,
            "done": done,
            "policy": self.policy.value,
            "tools": {"browser": bool(self.tools is not None and self.spec.tools.browser)},
        }

    def baseline_round(self) -> None:
        for ep in self.spec.endpoints:
            self.add_action(origin="baseline", op_name="http.observe", params={"path": ep.split("?")[0]}, rnd=0)
        # M8 discovery: what the application itself describes (read-only GETs on the authorized target only)
        for path in (("/", *WELL_KNOWN_INTERFACE_DOCUMENTS) if self.spec.discovery else ()) + tuple(
            self.spec.interface_documents
        ):
            self.add_action(origin="baseline", op_name="http.discover", params={"path": path}, rnd=0)
        self.add_action(origin="baseline", op_name="check.security_headers", params={"path": "/"}, rnd=0)
        if self.mgr:
            self.add_action(origin="baseline", op_name="runtime.instrumentation", params={}, rnd=0)
            t = self.spec.tools
            if t.browser:
                self.add_action(origin="baseline", op_name="browser.observe", params={"path": "/"}, rnd=0)
            if t.zap in ("baseline", "active"):
                self.add_action(origin="baseline", op_name="zap.baseline", params={}, rnd=0)
            if t.zap == "active":  # still decided by policy: below P3 or without DAST_ACTIVE it is refused
                self.add_action(origin="baseline", op_name="zap.active_scan", params={}, rnd=0)

    def discovered(self) -> dict[str, dict[str, Any]]:
        """Endpoints the application described (OpenAPI, same-origin links), merged by path; never operator input."""
        out: dict[str, dict[str, Any]] = {}
        for r in self.conn.execute(
            "SELECT result_json FROM dynamic_actions WHERE session_id=? AND operation='http.discover'"
            " AND state='SUCCEEDED' ORDER BY seq",
            (self.sid,),
        ):
            for e in (json.loads(r["result_json"] or "{}").get("observations") or {}).get("endpoints") or []:
                cur = out.setdefault(e["path"], {"params": [], "url_params": [], "protected": None, "sources": []})
                cur["params"] = sorted(set(cur["params"]) | set(e.get("params") or []))[:10]
                cur["url_params"] = sorted(set(cur["url_params"]) | set(e.get("url_params") or []))[:10]
                if e.get("protected") is not None:
                    cur["protected"] = bool(cur["protected"]) or bool(e["protected"])
                cur["sources"] = sorted(set(cur["sources"]) | set(e.get("sources") or []))
        return out

    def discovery_step(self) -> int:
        """Crawl one level deeper: read newly linked pages (bounded) and observe every discovered endpoint once.

        Recorded with origin ``baseline`` (passive observation, like the operator-listed endpoints); provenance of each
        endpoint stays in the http.discover results and in the provider context (``endpoint_meta``)."""
        added = 0
        found = self.discovered()
        read = {
            json.loads(r["parameters_json"])["path"]
            for r in self.conn.execute(
                "SELECT parameters_json FROM dynamic_actions WHERE session_id=? AND operation='http.discover'",
                (self.sid,),
            )
        }
        for path, e in sorted(found.items()):
            if self.add_action(origin="baseline", op_name="http.observe", params={"path": path}, rnd=0):
                added += 1
            if (
                self.spec.discovery
                and "link" in e["sources"]
                and path not in read
                and len(read) < DISCOVERY_MAX_PAGES
                and self.add_action(origin="baseline", op_name="http.discover", params={"path": path}, rnd=0)
            ):
                read.add(path)
                added += 1
        return added

    def proposal_round(self, rnd: int) -> int:
        raw = self.provider.propose(self.context())
        try:
            ps = parse_proposals(raw)
        except ValidationFailed as exc:
            self.limitation(f"round {rnd}: provider output rejected ({exc.message}); no proposals used")
            return 0
        if ps.refusal:
            self.limitation(f"round {rnd}: provider refused; coverage incomplete (not circumvented)")
            return 0
        hyps = {h.id: h for h in ps.hypotheses}
        added = 0
        for p in ps.proposals:
            h = hyps.get(p.hypothesis)
            if h is None:
                self.add_action(
                    origin="proposal", op_name="invalid.missing_hypothesis", params={}, rnd=rnd, proposal=p.model_dump()
                )
                continue
            if self.add_action(
                origin="proposal",
                op_name=p.operation,
                params=p.parameters,
                rnd=rnd,
                hypothesis=h.statement,
                proposal=p.model_dump(),
            ):
                added += 1
        return added

    def limitation(self, text: str) -> None:
        with write_tx(self.conn):
            lim = json.loads(_session(self.conn, self.sid)["limitations_json"])
            lim.append(text)
            self.conn.execute("UPDATE dynamic_sessions SET limitations_json=? WHERE id=?", (json.dumps(lim), self.sid))

    def runnable(self) -> list[str]:
        ap.expire_due(self.conn)
        out = [
            r["id"]
            for r in self.conn.execute(
                "SELECT id FROM dynamic_actions WHERE session_id=? AND state='PENDING' AND origin != 'reproduction'"
                " ORDER BY seq",
                (self.sid,),
            )
        ]
        for r in self.conn.execute(
            "SELECT a.id, q.state FROM dynamic_actions a JOIN approval_requests q ON q.id=a.approval_id WHERE"
            " a.session_id=? AND a.state='BLOCKED_APPROVAL' ORDER BY a.seq",
            (self.sid,),
        ):
            if r["state"] == "APPROVED":
                out.append(r["id"])
            elif r["state"] in ("EXPIRED", "DENIED", "DECLINED_REPORT_ONLY", "REVOKED", "CANCELLED", "SUPERSEDED"):
                self._finish(r["id"], "SKIPPED", f"approval {r['state'].lower()}")
        return out

    def interpret(self, rnd: int) -> None:
        results = [
            {"operation": r["operation"], "assertion": json.loads(r["result_json"] or "{}").get("assertion")}
            for r in self.conn.execute(
                "SELECT operation, result_json FROM dynamic_actions WHERE session_id=?"
                " AND round=? AND state='SUCCEEDED'",
                (self.sid, rnd),
            )
        ]
        try:
            interp = parse_interpretation(self.provider.interpret({"results": results}))
            _store_evidence(
                self.conn,
                self.engine,
                self.aid,
                f"dynamic-interpretation-{rnd}.json",
                canonical_json(
                    {"round": rnd, "notes": interp.notes, "note": "narrative only; never changes a finding status"}
                ).encode(),
                kind="dynamic_interpretation",
                simulated=getattr(self.provider, "simulated", True),
            )
        except ValidationFailed as exc:
            self.limitation(f"round {rnd}: interpretation rejected ({exc.message})")


class _ProposalRejected(ValueError):
    pass


class _IdentityBlocked(SafeError):
    code = "runtime_identity_changed"


def run_session(
    engine: Engine,
    sid: str,
    *,
    provider: Any = None,
    docker: Any = None,
    resolver: Any = None,
    max_rounds: int = 6,  # M8: more endpoints need more (bounded) rounds at 50 proposals per round
    cancel: CancelToken | None = None,
) -> dict[str, Any]:
    cancel = cancel or CancelToken()
    conn = engine.conn()
    try:
        reconcile(engine, sid)
        row = _session(conn, sid)
        if row["state"] not in ("READY", "WAITING_FOR_APPROVAL"):
            raise InvalidTransition(f"dynamic session is {row['state']}; run needs READY or WAITING_FOR_APPROVAL")
        me = identity.capture(os.getpid())
        _transition(
            conn,
            sid,
            "RUNNING",
            "executor started",
            actor="executor",
            extra={
                "epoch": int(row["epoch"]) + (0 if row["state"] == "WAITING_FOR_APPROVAL" else 1),
                "executor_json": json.dumps(me.to_row() if me else {"pid": os.getpid()}),
            },
        )
    finally:
        conn.close()
    run = _Run(engine, sid, provider=provider, docker=docker, resolver=resolver, cancel=cancel)
    stop = threading.Event()
    awake = keepawake.start() if engine.config.runtime.keep_awake else None

    def watch() -> None:
        c = engine.conn()
        try:
            while not stop.wait(0.2):
                r = c.execute("SELECT cancel_requested_at FROM dynamic_sessions WHERE id=?", (sid,)).fetchone()
                if r is not None and r["cancel_requested_at"]:
                    cancel.cancel("stop requested")
                    return
        finally:
            c.close()

    threading.Thread(target=watch, daemon=True).start()
    try:
        rnd = int(run.row["round"])
        if rnd == 0 and not run.conn.execute("SELECT 1 FROM dynamic_actions WHERE session_id=?", (sid,)).fetchone():
            run.baseline_round()
        while True:
            for action in run.runnable():
                if cancel.cancelled:
                    break
                run.execute(action)
            if cancel.cancelled:
                break
            if rnd == 0:  # bounded crawl of what the application describes, before any proposal
                _crawl(run, cancel)
            if _stopped(cancel):
                break
            run.interpret(rnd)
            if rnd >= max_rounds:
                break
            rnd += 1
            with write_tx(run.conn):
                run.conn.execute("UPDATE dynamic_sessions SET round=? WHERE id=?", (rnd, sid))
            added = run.proposal_round(rnd)
            if added == 0 and not run.runnable():
                break
        return _settle(run, cancel)
    except _IdentityBlocked as exc:
        _transition(run.conn, sid, "BLOCKED", f"runtime identity changed: {exc.message}", actor="executor")
        _teardown(engine, sid, docker)
        return status(engine, sid)
    except SafeError as exc:
        with contextlib.suppress(SafeError):
            _transition(run.conn, sid, "FAILED", exc.message, actor="executor")
        _teardown(engine, sid, docker)
        return status(engine, sid)
    except BaseException:
        with contextlib.suppress(Exception):
            _interrupt(run.conn, sid, "executor stopped unexpectedly")
        raise
    finally:
        stop.set()
        if awake is not None:
            awake.stop()
        run.conn.close()


def _stopped(cancel: CancelToken) -> bool:  # re-read each time: the watcher thread may cancel at any point
    return cancel.cancelled


def _crawl(run: _Run, cancel: CancelToken) -> None:
    for _depth in range(DISCOVERY_MAX_DEPTH):
        if _stopped(cancel) or not run.discovery_step():
            return
        for action in run.runnable():
            if _stopped(cancel):
                return
            run.execute(action)


def _settle(run: _Run, cancel: CancelToken) -> dict[str, Any]:
    sid = run.sid
    if cancel.cancelled or _session(run.conn, sid)["cancel_requested_at"]:
        with write_tx(run.conn):
            run.conn.execute(
                "UPDATE dynamic_actions SET state='CANCELLED', error='session stopped' WHERE session_id=?"
                " AND state IN ('PENDING','BLOCKED_APPROVAL')",
                (sid,),
            )
            for r in run.conn.execute(
                "SELECT id FROM approval_requests WHERE session_id=? AND state IN ('PENDING','APPROVED')", (sid,)
            ).fetchall():
                ap.set_state(run.conn, r["id"], ApprovalState.CANCELLED, reason="session stopped")
        _transition(
            run.conn,
            sid,
            "CANCELLED",
            cancel.reason or "stop requested",
            actor="executor",
            extra={"limitations_json": json.dumps(limitations(run.conn, sid))},
        )
        _teardown(run.engine, sid, run.mgr.docker if run.mgr else None)
        return status(run.engine, sid)
    pending = run.conn.execute(
        "SELECT count(*) FROM approval_requests WHERE session_id=? AND state='PENDING'", (sid,)
    ).fetchone()[0]
    if pending:
        _transition(
            run.conn,
            sid,
            "WAITING_FOR_APPROVAL",
            f"{pending} validation(s) await an owner decision; all other work finished",
            actor="executor",
        )
        return status(run.engine, sid)
    _transition(
        run.conn,
        sid,
        "COMPLETED_WITH_LIMITATIONS",
        "all authorized work finished",
        actor="executor",
        extra={"limitations_json": json.dumps(limitations(run.conn, sid))},
    )
    _teardown(run.engine, sid, run.mgr.docker if run.mgr else None)
    return status(run.engine, sid)


def limitations(conn: sqlite3.Connection, sid: str) -> list[str]:
    row = _session(conn, sid)
    out = list(json.loads(row["limitations_json"]))
    out.append(
        "proposals came from the deterministic synthetic provider (SIMULATED reasoning; says nothing about "
        "real-model effectiveness; real inference disabled)"
    )
    for op in OPERATIONS.values():
        if not op.available:
            out.append(f"{op.name}: NOT TESTED — {op.unavailable_reason}")
    counts = {
        r["state"]: r["n"]
        for r in conn.execute("SELECT state, count(*) n FROM dynamic_actions WHERE session_id=? GROUP BY state", (sid,))
    }
    for st in ("DENIED", "FAILED", "SKIPPED", "CANCELLED"):
        if counts.get(st):
            out.append(f"{counts[st]} action(s) {st.lower()} (recorded with reasons)")
    for f in conn.execute(
        "SELECT stable_id, finding_class, validation_state FROM dynamic_findings WHERE session_id=?"
        " AND validation_state IN ('DECLINED_REPORT_ONLY','DENIED','EXPIRED','CANCELLED',"
        "'AWAITING_APPROVAL')",
        (sid,),
    ):
        out.append(f"{f['stable_id']} {f['finding_class']}: not validated ({f['validation_state']})")
    out.append("replica differs from production in the recorded dimensions; see production_applicability")
    out.append("no release decision here (see `safe gate evaluate`); runtime findings are not production verdicts")
    return out


def _teardown(engine: Engine, sid: str, docker: Any) -> dict[str, Any] | None:
    conn = engine.conn()
    try:
        env = _session(conn, sid)["environment_id"]
    finally:
        conn.close()
    if not env:
        return None
    return EnvironmentManager(engine, docker).teardown(env, reason="session ended")


def _interrupt(conn: sqlite3.Connection, sid: str, reason: str) -> None:
    with write_tx(conn):
        conn.execute("UPDATE dynamic_actions SET state='PENDING' WHERE session_id=? AND state='RUNNING'", (sid,))
        _transition(conn, sid, "INTERRUPTED", reason, actor="reconciler")


def reconcile(engine: Engine, sid: str) -> None:
    conn = engine.conn()
    try:
        row = _session(conn, sid)
        if row["state"] != "RUNNING":
            return
        ex = json.loads(row["executor_json"] or "{}")
        ident = (
            identity.from_row({k: ex.get(k) for k in ("pid", "pgid", "sid", "start_time", "exe", "boot_id", "uid")})
            if ex.get("start_time")
            else None
        )
        if ident is not None:
            if ident.pid == os.getpid():
                me = identity.capture(os.getpid())
                if me is not None and me.start_time == ident.start_time:
                    return
            elif identity.process_alive(ident):
                return
        _interrupt(conn, sid, "executor is no longer running")
    finally:
        conn.close()


# ------------------------------------------------------------------------------ owner operations


def stop_session(engine: Engine, sid: str, *, actor: str = "cli", docker: Any = None) -> dict[str, Any]:
    conn = engine.conn()
    try:
        row = _session(conn, sid)
        with write_tx(conn):
            conn.execute("UPDATE dynamic_sessions SET cancel_requested_at=? WHERE id=?", (now_iso(), sid))
        if row["state"] in ("CREATED", "READY", "WAITING_FOR_APPROVAL", "INTERRUPTED", "BLOCKED", "FAILED"):
            with write_tx(conn):
                conn.execute(
                    "UPDATE dynamic_actions SET state='CANCELLED', error='session stopped' WHERE"
                    " session_id=? AND state IN ('PENDING','BLOCKED_APPROVAL')",
                    (sid,),
                )
                for r in conn.execute(
                    "SELECT id FROM approval_requests WHERE session_id=? AND state IN ('PENDING','APPROVED')", (sid,)
                ).fetchall():
                    ap.set_state(conn, r["id"], ApprovalState.CANCELLED, reason=f"session stopped by {actor}")
            _transition(
                conn,
                sid,
                "CANCELLED",
                f"stopped by {actor}",
                actor=actor,
                extra={"limitations_json": json.dumps(limitations(conn, sid))},
            )
            _teardown(engine, sid, docker)
    finally:
        conn.close()
    return status(engine, sid)


def finish_session(engine: Engine, sid: str, *, actor: str = "cli", docker: Any = None) -> dict[str, Any]:
    """Finish without pending validations: they are cancelled, findings keep their evidence (AC-M5-13)."""
    conn = engine.conn()
    try:
        row = _session(conn, sid)
        if row["state"] not in ("WAITING_FOR_APPROVAL", "READY"):
            raise InvalidTransition(f"dynamic session is {row['state']}")
        with write_tx(conn):
            for r in conn.execute(
                "SELECT id, finding_id FROM approval_requests WHERE session_id=? AND state IN ('PENDING','APPROVED')",
                (sid,),
            ).fetchall():
                ap.set_state(conn, r["id"], ApprovalState.CANCELLED, reason="finished without pending validations")
                conn.execute(
                    "UPDATE dynamic_findings SET validation_state='CANCELLED', updated_at=? WHERE"
                    " session_id=? AND stable_id=?",
                    (now_iso(), sid, r["finding_id"]),
                )
            conn.execute(
                "UPDATE dynamic_actions SET state='SKIPPED', error='finished without pending validations'"
                " WHERE session_id=? AND state IN ('BLOCKED_APPROVAL','PENDING')",
                (sid,),
            )
        _transition(
            conn,
            sid,
            "COMPLETED_WITH_LIMITATIONS",
            f"finished without pending validations by {actor}",
            actor=actor,
            extra={"limitations_json": json.dumps(limitations(conn, sid))},
        )
    finally:
        conn.close()
    _teardown(engine, sid, docker)
    return status(engine, sid)


def resume_session(engine: Engine, sid: str, *, actor: str = "cli", docker: Any = None) -> dict[str, Any]:
    """After an interruption: re-provision a fresh replica (old approvals no longer bind to it)."""
    reconcile(engine, sid)
    conn = engine.conn()
    try:
        row = _session(conn, sid)
        if row["state"] != "INTERRUPTED":
            raise InvalidTransition(f"dynamic session is {row['state']}; only interrupted sessions resume")
        if row["environment_id"]:
            EnvironmentManager(engine, docker).teardown(row["environment_id"], reason="recovery before resume")
        _transition(
            conn,
            sid,
            "PREPARING",
            f"resumed by {actor}",
            actor=actor,
            extra={"environment_id": None, "cancel_requested_at": None},
        )
    finally:
        conn.close()
    return prepare(engine, sid, docker=docker, actor=actor)


def decide_approval(
    engine: Engine,
    approval_id: str,
    decision: str,
    *,
    channel: str,
    principal_id: str,
    confirm: str | None = None,
    note: str = "",
    actor: str = "cli",
    docker: Any = None,
) -> dict[str, Any]:
    conn = engine.conn()
    try:
        state = ap.decide(
            conn,
            approval_id,
            DecisionKind(decision),
            channel=channel,
            principal_id=principal_id,
            confirm=confirm,
            note=note,
            actor=actor,
        )
        sid = ap.load(conn, approval_id)[0]["session_id"]
    finally:
        conn.close()
    if decision == DecisionKind.STOP_ASSESSMENT.value:
        stop_session(engine, sid, actor=actor, docker=docker)
    return {"approval_id": approval_id, "state": state.value, "session": status(engine, sid)}


# ------------------------------------------------------------------------------------------ reading


def status(engine: Engine, sid: str) -> dict[str, Any]:
    conn = engine.conn()
    try:
        row = _session(conn, sid)
        actions = [
            dict(r)
            for r in conn.execute(
                "SELECT id, seq, round, origin, operation, policy_level, decision, decision_reason, state, approval_id,"
                " error FROM dynamic_actions WHERE session_id=? ORDER BY seq",
                (sid,),
            )
        ]
        findings = list_findings(conn, sid)
        env = None
        if row["environment_id"]:
            e = conn.execute(
                "SELECT id, state, state_reason, gateway_url, isolation, isolation_report_json,"
                " replica_json FROM runtime_environments WHERE id=?",
                (row["environment_id"],),
            ).fetchone()
            if e is not None:
                rep = json.loads(e["isolation_report_json"] or "{}")
                env = {
                    "id": e["id"],
                    "state": e["state"],
                    "state_reason": e["state_reason"],
                    "isolation": e["isolation"],
                    "isolation_result": rep.get("result"),
                    "isolation_failures": rep.get("failures"),
                    "replica_limitations": json.loads(e["replica_json"] or "{}").get("limitations"),
                }
        approvals = ap.list_requests(conn, session_id=sid)
        try:
            m = AuthorizationManifestV2.model_validate_json(row["manifest_json"])
            env_class: str | None = _env_auth(m, _target_name(row)).environment_class.value
        except (SafeError, ValueError):
            env_class = None
        return {
            "session_id": sid,
            "environment_class": env_class,
            "production_restricted": env_class == "production",
            "assessment_id": row["assessment_id"],
            "state": row["state"],
            "state_reason": row["state_reason"],
            "selected_policy": row["selected_policy"],
            "provider": row["provider"],
            "manifest_sha256": row["manifest_sha256"],
            "round": row["round"],
            "environment": env,
            "actions": actions,
            "findings": findings,
            "approvals": [
                {k: a[k] for k in ("approval_id", "state", "operation", "finding_id", "confirm_with", "expires_at")}
                for a in approvals
            ],
            "limitations": json.loads(row["limitations_json"]),
            "label": "dynamic testing against a SAFE-managed replica; proposals SIMULATED (synthetic provider)",
        }
    finally:
        conn.close()


def list_findings(conn: sqlite3.Connection, sid: str) -> list[dict[str, Any]]:
    return [
        {
            "id": r["stable_id"],
            "finding_class": r["finding_class"],
            "location": r["location"],
            "title": r["title"],
            "severity": r["severity"],
            "status": r["status"],
            "validation_state": r["validation_state"],
            "evidence": json.loads(r["evidence_json"]),
            "production_applicability": r["production_applicability"],
            "decision_note": r["decision_note"],
        }
        for r in conn.execute(
            "SELECT * FROM dynamic_findings WHERE session_id=? ORDER BY finding_class, location", (sid,)
        )
    ]


def list_sessions(engine: Engine, assessment_id: str | None = None) -> list[dict[str, Any]]:
    conn = engine.conn()
    try:
        q = "SELECT id, assessment_id, state, selected_policy, environment_id, created_at FROM dynamic_sessions"
        rows = conn.execute(q + " WHERE assessment_id=?", (assessment_id,)) if assessment_id else conn.execute(q)
        return [dict(r) for r in rows]
    finally:
        conn.close()
