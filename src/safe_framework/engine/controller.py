"""Lifecycle controller: the single engine API used by both the CLI and the local service (ARC-02).

create → start (idempotent) → status → stop (graceful / force) → resume, plus reconciliation of
runner liveness after crashes and restarts. Every state change goes through
:func:`safe_framework.store.repo.transition_assessment`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import sqlite3
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safe_framework.config import SafeConfig, load_config, write_default_config
from safe_framework.engine.snapshot import MANIFEST_NAME, ensure_assessment_dirs, verify_snapshot
from safe_framework.engine.states import (
    ACTIVE_STATES,
    RESUMABLE_STATES,
    RUNNER_EXPECTED_STATES,
    STOP_IN_PROGRESS,
    STOPPABLE_STATES,
    AssessmentState,
    Depth,
)
from safe_framework.errors import (
    AuthorizationDenied,
    Conflict,
    IntegrityViolation,
    PrerequisiteMissing,
    SafeError,
    ValidationFailed,
)
from safe_framework.fsutil import ensure_private_dir, set_private_umask
from safe_framework.paths import Layout, resolve_evidence_dir, resolve_state_dir
from safe_framework.policy.manifest import AuthorizationManifest, canonical, ensure_current, parse_manifest
from safe_framework.policy.resources import require_disk
from safe_framework.policy.targets import get_target, resolve_commit, verify_identity, verify_target
from safe_framework.scanners.sandbox import sandbox_available
from safe_framework.standards.profiles import bind_profile, check_profile_against, get_profile, profile_sha256
from safe_framework.standards.store import (
    CatalogSelection,
    CatalogStore,
    pin_catalogs,
    pinned_catalogs,
    resolve_selection,
)
from safe_framework.store import repo
from safe_framework.store.db import connect, integrity_check, write_tx
from safe_framework.store.migrations import migrate
from safe_framework.supervision import identity
from safe_framework.supervision.spawn import reap_children, spawn_runner
from safe_framework.timeutil import age_seconds, now_iso

A = AssessmentState
KEY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
SIMULATION_REQUIRED = (
    'Choose the assessment mode explicitly: --static (API: "static": true) runs the sandboxed deterministic '
    'scanners (M3; static analysis only, no AI review or dynamic testing), or --simulate (API: "simulate": '
    "true) runs the engine-validation profile, which performs NO security analysis."
)


@dataclass
class Engine:
    layout: Layout
    config: SafeConfig
    warnings: list[str]

    def conn(self) -> sqlite3.Connection:
        return connect(self.layout.db_file)


def build_layout(
    state_dir: str | os.PathLike[str] | None = None, evidence_dir: str | os.PathLike[str] | None = None
) -> tuple[Layout, SafeConfig]:
    state = resolve_state_dir(state_dir)
    cfg = load_config(state / "config.yaml") if state.is_dir() else SafeConfig()
    return Layout(state, resolve_evidence_dir(evidence_dir, cfg.storage.evidence_dir)), cfg


def initialize(
    state_dir: str | os.PathLike[str] | None = None, evidence_dir: str | os.PathLike[str] | None = None
) -> tuple[Engine, dict[str, Any]]:
    """Create private directories, default configuration and the migrated database (repeatable)."""
    set_private_umask()
    layout, _ = build_layout(state_dir, evidence_dir)
    created: list[str] = []
    warnings: list[str] = []
    for d in (layout.state_dir, layout.run_dir, layout.logs_dir, layout.backups_dir, layout.evidence_dir):
        if not d.exists():
            created.append(str(d))
        warnings += ensure_private_dir(d)
    if not layout.config_file.exists():
        write_default_config(layout.config_file)
        created.append(str(layout.config_file))
    cfg = load_config(layout.config_file)
    layout = Layout(layout.state_dir, resolve_evidence_dir(evidence_dir, cfg.storage.evidence_dir))
    warnings += ensure_private_dir(layout.evidence_dir)
    fresh = not layout.db_file.exists()
    conn = connect(layout.db_file, create=True)
    try:
        applied = migrate(conn, backups_dir=layout.backups_dir)
    finally:
        conn.close()
    if fresh:
        created.append(str(layout.db_file))
    return Engine(layout, cfg, warnings), {"created": created, "migrations_applied": applied, "warnings": warnings}


def open_engine(
    state_dir: str | os.PathLike[str] | None = None, evidence_dir: str | os.PathLike[str] | None = None
) -> Engine:
    """Open an initialized installation; applies pending migrations (with backup) and checks integrity."""
    set_private_umask()
    layout, cfg = build_layout(state_dir, evidence_dir)
    if not layout.db_file.exists():
        raise PrerequisiteMissing("SAFE is not initialized; run `safe init` first", code="not_initialized")
    warnings: list[str] = []
    for d in (layout.state_dir, layout.run_dir, layout.logs_dir, layout.backups_dir, layout.evidence_dir):
        warnings += ensure_private_dir(d)
    conn = connect(layout.db_file)
    try:
        if integrity_check(conn) != "ok":
            raise SafeError("state database failed its integrity check; restore from backups/", code="db_corrupt")
        migrate(conn, backups_dir=layout.backups_dir)
    finally:
        conn.close()
    return Engine(layout, cfg, warnings)


# ------------------------------------------------------------------------------ create / start


def create_assessment(
    engine: Engine,
    target_ref: str,
    depth: str,
    *,
    simulate: bool,
    ref: str = "HEAD",
    idempotency_key: str | None = None,
    manifest: AuthorizationManifest | None = None,
    actor: str = "cli",
    catalogs: Sequence[CatalogSelection] = (),
    allow_draft_catalogs: bool = False,
    allow_synthetic_catalogs: bool = False,
    applicability_profile: str | None = None,
    static: bool = False,
    capabilities: Sequence[str] | None = None,
    group_id: str | None = None,
    role: str = "primary",
) -> tuple[sqlite3.Row, bool]:
    if simulate == static:
        raise PrerequisiteMissing(SIMULATION_REQUIRED, code="capability_unavailable")
    if static:
        no_sandbox = sandbox_available()
        if no_sandbox is not None:
            raise PrerequisiteMissing(
                f"static assessments need the scanner sandbox, which is unavailable here: {no_sandbox}",
                code="capability_unavailable",
            )
    mode = "static" if static else "simulated"
    try:
        dep = Depth(depth)
    except ValueError as exc:
        raise ValidationFailed("depth must be quick, standard or deep") from exc
    caps = _validate_selection(capabilities, role, group_id)
    if idempotency_key is not None and not KEY_RE.match(idempotency_key):
        raise ValidationFailed("idempotency key must match ^[A-Za-z0-9._:-]{1,128}$")
    conn = engine.conn()
    try:
        target = get_target(conn, target_ref)
        identity = verify_identity(conn, target, None)  # moved tags, changed artifacts, re-tagged images refused
        if target.kind in ("artifact", "container_image") and identity is not None:
            commit = f"{target.kind}:{identity.get('sha256') or identity.get('manifest_digest')}"
        else:
            commit = resolve_commit(target, ref)
        cfg_json = engine.config.canonical_json()
        cfg_sha = engine.config.sha256()
        man_json, man_sha = canonical(manifest) if manifest is not None else (None, None)
        if manifest is not None:
            ensure_current(manifest)
        catalog_rows = [
            resolve_selection(conn, sel, allow_draft=allow_draft_catalogs, allow_synthetic=allow_synthetic_catalogs)
            for sel in catalogs
        ]
        pins = ",".join(f"{r['catalog_id']}@{r['version']}:{r['normalized_sha256']}" for r in catalog_rows)
        profile = None
        if applicability_profile is not None:
            profile = get_profile(applicability_profile)
            store = CatalogStore(engine.layout.state_dir)
            check_profile_against(
                profile, {r["catalog_id"]: store.load(conn, r["catalog_id"], r["version"]) for r in catalog_rows}
            )
        fingerprint = hashlib.sha256(
            f"{target.id}|{commit}|{dep.value}|{mode}|{cfg_sha}|{man_sha}".encode()
            + (f"|catalogs={pins}".encode() if pins else b"")
            + (f"|profile={profile_sha256(profile)}".encode() if profile is not None else b"")
            + (f"|capabilities={','.join(caps)}".encode() if caps is not None else b"")
            + (f"|group={group_id}|role={role}".encode() if group_id else b"")
        ).hexdigest()
        key = idempotency_key or hashlib.sha256(f"{fingerprint}|{int(time.time() // 60)}".encode()).hexdigest()[:40]
        with write_tx(conn):
            existing = conn.execute("SELECT * FROM assessments WHERE idempotency_key = ?", (key,)).fetchone()
            if existing is not None:
                if existing["request_sha256"] != fingerprint:
                    raise Conflict(
                        "idempotency key was already used with different parameters", code="idempotency_conflict"
                    )
                return existing, False
            aid = repo.new_id("asm")
            now = now_iso()
            conn.execute(
                "INSERT INTO assessments(id, target_id, depth, mode, state, state_reason, idempotency_key,"
                " request_sha256, config_sha256, run_epoch, snapshot_commit, manifest_sha256, created_at, updated_at)"
                " VALUES (?,?,?,?,'CREATED','created',?,?,?,0,?,?,?,?)",
                (aid, target.id, dep.value, mode, key, fingerprint, cfg_sha, commit, man_sha, now, now),
            )
            conn.execute(
                "INSERT INTO assessment_configs(assessment_id, config_json, sha256, created_at) VALUES (?,?,?,?)",
                (aid, cfg_json, cfg_sha, now),
            )
            if manifest is not None:
                conn.execute(
                    "INSERT INTO authorization_manifests(id, assessment_id, sha256, content_json, valid_until,"
                    " created_at) VALUES (?,?,?,?,?,?)",
                    (repo.new_id("man"), aid, man_sha, man_json, manifest.valid_until.isoformat(), now),
                )
            pin_catalogs(conn, aid, catalog_rows)
            if profile is not None:
                bind_profile(conn, aid, profile)
            if caps is not None or group_id is not None or role != "primary":
                conn.execute(
                    "INSERT INTO assessment_selections(assessment_id, group_id, role, capabilities_json, created_at)"
                    " VALUES (?,?,?,?,?)",
                    (aid, group_id, role, json.dumps(caps) if caps is not None else None, now),
                )
            conn.execute(
                "INSERT INTO state_transitions(assessment_id, from_state, to_state, reason, actor, run_epoch,"
                " created_at) VALUES (?,NULL,'CREATED','created',?,0,?)",
                (aid, actor, now),
            )
            repo.append_event(
                conn,
                aid,
                "state",
                {
                    "from": None,
                    "to": "CREATED",
                    "actor": actor,
                    "depth": dep.value,
                    "mode": mode,
                    "commit": commit,
                    "catalogs": [f"{r['catalog_id']}@{r['version']}" for r in catalog_rows],
                    "applicability_profile": profile.profile_id if profile is not None else None,
                    "capabilities": caps,
                    "group_id": group_id,
                    "role": role,
                },
            )
            row = repo.get_assessment(conn, aid)
        return row, True
    finally:
        conn.close()


def plan_view(
    engine: Engine,
    target_ref: str,
    depth: str,
    *,
    capabilities: Sequence[str] = (),
    policy: str = "P1",
) -> dict[str, Any]:
    """The plan shown before a static assessment starts (AC-M3-08): selected ∩ applicable capabilities,
    every excluded capability with its NOT TESTED reason, and the scanners each phase runs at ``depth``."""
    from safe_framework.engine.architecture import preview as architecture_preview
    from safe_framework.engine.planner import build_static_plan
    from safe_framework.schemas.common import PolicyLevel, TargetKind
    from safe_framework.schemas.policy import Capability, PlanTarget, compute_effective_plan
    from safe_framework.standards.profiles import load_profiles

    try:
        dep = Depth(depth)
        selected = frozenset(Capability(c) for c in capabilities) if capabilities else frozenset(Capability)
        pol = PolicyLevel(policy)
    except ValueError as exc:
        raise ValidationFailed(f"invalid plan parameter: {exc}") from exc
    conn = engine.conn()
    try:
        target = get_target(conn, target_ref)
    finally:
        conn.close()
    entries = compute_effective_plan(
        selected, [PlanTarget(target_identity_id=target.id, kind=TargetKind(target.kind))], pol
    )
    phases = [
        {
            "phase": pp.spec.key,
            "availability": pp.availability,
            "reason": pp.reason,
            "scanners": [u.unit_key for u in pp.units],
        }
        for pp in build_static_plan(dep, frozenset(c.value for c in selected) if capabilities else None)
    ]
    return {
        "target": target.name,
        "target_kind": target.kind,
        "depth": dep.value,
        "policy": pol.value,
        "capabilities": [
            {
                "capability": e.capability.value,
                "runs": e.runs_in_this_build,
                "coverage": e.coverage_state,
                "reasons": [r.value for r in e.reasons],
                "milestone": e.operational_in_milestone,
            }
            for e in sorted(entries, key=lambda x: x.capability.value)
        ],
        "not_selected": sorted(c.value for c in set(Capability) - set(selected)),
        "phases": phases,
        # UI-02 (M8): detected architecture (file names only) and the profiles the owner may select
        "architecture": architecture_preview(target),
        "profiles": [
            {
                "profile_id": p.profile_id,
                "version": p.version,
                "title": p.title,
                "description": p.description,
                "catalogs": [sel.catalog_id for sel in p.selections],
            }
            for p in load_profiles().values()
        ],
    }


TARGET_ROLES = ("primary", "component", "dependency", "artifact", "container_image", "documentation", "related")
GROUP_RE = re.compile(r"^grp_[A-Za-z0-9]{6,64}$")


def _validate_selection(capabilities: Sequence[str] | None, role: str, group_id: str | None) -> list[str] | None:
    from safe_framework.schemas.policy import Capability

    if role not in TARGET_ROLES:
        raise ValidationFailed(f"role must be one of {', '.join(TARGET_ROLES)}")
    if group_id is not None and not GROUP_RE.match(group_id):
        raise ValidationFailed("invalid assessment group id")
    if capabilities is None:
        return None
    try:
        caps = sorted({Capability(c).value for c in capabilities})
    except ValueError as exc:
        raise ValidationFailed(f"unknown testing discipline: {exc}") from exc
    if not caps:
        raise ValidationFailed("select at least one testing discipline")
    return caps


def _marks(items: object) -> str:
    """Placeholder list for an IN clause (values are always bound parameters, never interpolated)."""
    return ",".join("?" * len(items))  # type: ignore[arg-type]


SpawnFn = Callable[[Layout, str, int], subprocess.Popen[bytes]]


def _check_capacity(conn: sqlite3.Connection, engine: Engine, row: sqlite3.Row) -> None:
    active = conn.execute(
        f"SELECT id, depth FROM assessments WHERE id != ? AND state IN ({_marks(ACTIVE_STATES)})",  # noqa: S608
        (row["id"], *[s.value for s in ACTIVE_STATES]),
    ).fetchall()
    if len(active) >= engine.config.concurrency.max_concurrent_assessments:
        raise Conflict(f"concurrency limit reached ({len(active)} active assessments)", code="capacity")
    if row["depth"] == Depth.DEEP.value:
        deep = sum(1 for a in active if a["depth"] == Depth.DEEP.value)
        if deep >= engine.config.concurrency.max_deep_assessments:
            raise Conflict(
                "another Deep assessment is active (one Deep assessment at a time by default)", code="deep_lock"
            )


def start_assessment(
    engine: Engine, assessment_id: str, *, foreground: bool = False, spawn: SpawnFn = spawn_runner, actor: str = "cli"
) -> tuple[sqlite3.Row, bool]:
    """Idempotent start. Returns (row, spawned). Only the caller that wins CREATED→QUEUED spawns."""
    conn = engine.conn()
    try:
        with write_tx(conn):
            row = repo.get_assessment(conn, assessment_id)
            state = A(row["state"])
            if state != A.CREATED:
                if state in RUNNER_EXPECTED_STATES:
                    return row, False
                raise Conflict(f"assessment is {state.value}; use `safe resume` to continue it")
            _check_capacity(conn, engine, row)
            require_disk(engine.layout.evidence_dir, engine.config.storage)
            ensure_assessment_dirs(engine.layout.assessment_dir(assessment_id))
            repo.transition_assessment(
                conn,
                assessment_id,
                A.QUEUED,
                reason="start requested",
                actor=actor,
                expected_from=[A.CREATED],
                extra_updates={"run_epoch": 1},
            )
        if not foreground:
            _spawn(engine, conn, assessment_id, 1, spawn)
        return repo.get_assessment(conn, assessment_id), True
    finally:
        conn.close()


def _spawn(engine: Engine, conn: sqlite3.Connection, assessment_id: str, epoch: int, spawn: SpawnFn) -> None:
    try:
        proc = spawn(engine.layout, assessment_id, epoch)
    except Exception as exc:
        repo.transition_assessment(
            conn,
            assessment_id,
            A.FAILED,
            reason=f"runner could not be started: {exc}",
            actor="controller",
            expected_epoch=epoch,
        )
        raise SafeError("assessment runner could not be started") from exc
    ident = identity.capture(proc.pid)
    with write_tx(conn):
        vals: dict[str, Any] = ident.to_row() if ident else {"pid": proc.pid}
        conn.execute(
            "INSERT OR IGNORE INTO runners(id, assessment_id, run_epoch, state, pid, pgid, sid, start_time, exe,"
            " boot_id, uid, started_at) VALUES (?,?,?,'starting',?,?,?,?,?,?,?,?)",
            (
                repo.new_id("run"),
                assessment_id,
                epoch,
                vals.get("pid"),
                vals.get("pgid"),
                vals.get("sid"),
                vals.get("start_time"),
                vals.get("exe"),
                vals.get("boot_id"),
                vals.get("uid"),
                now_iso(),
            ),
        )
        repo.append_event(
            conn, assessment_id, "supervision", {"action": "runner_spawned", "pid": proc.pid, "run_epoch": epoch}
        )


def run_foreground(engine: Engine, assessment_id: str) -> int:
    from safe_framework.engine.runner import Runner

    conn = engine.conn()
    try:
        epoch = int(repo.get_assessment(conn, assessment_id)["run_epoch"])
    finally:
        conn.close()
    return Runner(engine.layout, assessment_id, epoch).run(foreground=True)


# ------------------------------------------------------------------------------ stop


def stop_assessment(
    engine: Engine,
    assessment_id: str,
    *,
    force: bool = False,
    confirm_force: bool = False,
    grace: float | None = None,
    wait: bool = True,
    timeout: float | None = None,
    actor: str = "cli",
) -> dict[str, Any]:
    if force and not confirm_force:
        raise ValidationFailed("force stop kills owned processes immediately; confirm with --confirm-force")
    if grace is not None and not (0 <= grace <= 300):
        raise ValidationFailed("grace must be between 0 and 300 seconds")
    conn = engine.conn()
    try:
        with write_tx(conn):
            row = repo.get_assessment(conn, assessment_id)
            state = A(row["state"])
            g = grace if grace is not None else engine.config.supervision.grace_seconds
            if state in STOPPABLE_STATES:
                repo.transition_assessment(
                    conn,
                    assessment_id,
                    A.STOP_REQUESTED,
                    reason="force stop requested" if force else "stop requested",
                    actor=actor,
                    extra_updates={
                        "stop_mode": "force" if force else "graceful",
                        "stop_requested_at": now_iso(),
                        "grace_seconds": g,
                    },
                )
            elif state in STOP_IN_PROGRESS:
                if force:
                    conn.execute("UPDATE assessments SET stop_mode='force' WHERE id=?", (assessment_id,))
            elif state == A.STOPPED:
                pass
            else:
                raise Conflict(f"assessment is {state.value}; there is nothing to stop", code="invalid_transition")
        if force:
            force_kill(engine, conn, assessment_id)
        if not wait:
            return status_dict(engine, conn, assessment_id)
        limit = timeout if timeout is not None else (g + engine.config.supervision.term_grace_seconds + 20.0)
        deadline = time.monotonic() + limit
        while time.monotonic() < deadline:
            reconcile_one(engine, conn, assessment_id)
            st = A(repo.get_assessment(conn, assessment_id)["state"])
            if st == A.STOPPED:
                break
            if (
                st == A.STOPPING
                and repo.get_assessment(conn, assessment_id)["cleanup_status"] == "unverified"
                and not runner_alive(conn, assessment_id)
            ):
                break
            time.sleep(0.2)
        return status_dict(engine, conn, assessment_id)
    finally:
        conn.close()


def force_kill(engine: Engine, conn: sqlite3.Connection, assessment_id: str) -> None:
    """Kill the runner's process group and every owned worker group (identity-validated)."""
    from safe_framework.engine.runner import terminate_owned_processes

    row = repo.get_assessment(conn, assessment_id)
    r = conn.execute(
        "SELECT * FROM runners WHERE assessment_id=? AND run_epoch=?", (assessment_id, row["run_epoch"])
    ).fetchone()
    if r is not None:
        ident = identity.from_row(r)
        if ident is not None:
            res = identity.signal_group(ident, signal.SIGKILL)
            repo.append_event(
                conn,
                assessment_id,
                "supervision",
                {
                    "action": "force_kill_runner",
                    "pgid": ident.pgid,
                    "sent": res.sent,
                    "verdict": res.validation.verdict.value,
                },
                level="warning",
            )
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and identity.is_alive(ident):
                time.sleep(0.05)
    terminate_owned_processes(conn, assessment_id, term_grace=0.5)


def runner_alive(conn: sqlite3.Connection, assessment_id: str) -> bool:
    row = repo.get_assessment(conn, assessment_id)
    r = conn.execute(
        "SELECT * FROM runners WHERE assessment_id=? AND run_epoch=?", (assessment_id, row["run_epoch"])
    ).fetchone()
    if r is None:
        return False
    ident = identity.from_row(r)
    return ident is not None and identity.validate_group(ident).verdict == identity.Verdict.VALID


# ------------------------------------------------------------------------------ resume


def resume_assessment(
    engine: Engine,
    assessment_id: str,
    *,
    revalidate: bool = False,
    retry_failed: bool = False,
    foreground: bool = False,
    manifest: AuthorizationManifest | None = None,
    spawn: SpawnFn = spawn_runner,
    actor: str = "cli",
) -> tuple[sqlite3.Row, list[str]]:
    conn = engine.conn()
    notes: list[str] = []
    try:
        reconcile_one(engine, conn, assessment_id)
        row = repo.get_assessment(conn, assessment_id)
        state = A(row["state"])
        if state not in RESUMABLE_STATES:
            raise Conflict(
                f"assessment is {state.value}; only STOPPED, INTERRUPTED or FAILED assessments resume",
                code="invalid_transition",
            )
        if state == A.FAILED and not retry_failed:
            raise Conflict(
                "resuming a FAILED assessment re-runs failed work; confirm with --retry-failed", code="retry_required"
            )
        target = get_target(conn, row["target_id"])
        verify_target(target)
        adir = engine.layout.assessment_dir(assessment_id)
        reset_all = False
        if row["snapshot_sha256"]:
            cfg = SafeConfig.model_validate_json(
                conn.execute(
                    "SELECT config_json FROM assessment_configs WHERE assessment_id=?", (assessment_id,)
                ).fetchone()["config_json"]
            )
            try:
                verify_snapshot(adir, row["snapshot_sha256"], cfg.storage.max_file_bytes)
            except IntegrityViolation as exc:
                if not revalidate:
                    raise IntegrityViolation(
                        f"target snapshot changed since the last run ({exc.message}); completed work cannot be "
                        "reused. Resume with --revalidate to quarantine the snapshot and re-run all work."
                    ) from exc
                _quarantine_snapshot(adir)
                reset_all = True
                notes.append("snapshot failed verification: quarantined; all work units will re-run")
        stored = conn.execute(
            "SELECT content_json, sha256 FROM authorization_manifests WHERE assessment_id=?"
            " ORDER BY created_at DESC LIMIT 1",
            (assessment_id,),
        ).fetchone()
        new_manifest: tuple[str, str] | None = None
        if manifest is not None:
            ensure_current(manifest)
            new_manifest = canonical(manifest)
            if stored is None or stored["sha256"] != new_manifest[1]:
                notes.append("authorization manifest changed: recorded and revalidated; dependent work re-runs")
        elif stored is not None:
            try:
                ensure_current(parse_manifest(json.loads(stored["content_json"])))
            except AuthorizationDenied as exc:
                raise AuthorizationDenied(f"{exc.message} (supply a new one with --authorization)") from exc
        if engine.config.sha256() != row["config_sha256"]:
            notes.append(
                "global configuration changed since creation; the assessment keeps its recorded configuration snapshot"
            )
        new_epoch = int(row["run_epoch"]) + 1
        with write_tx(conn):
            row = repo.get_assessment(conn, assessment_id)
            if A(row["state"]) not in RESUMABLE_STATES:
                raise Conflict("assessment state changed concurrently; retry", code="invalid_transition")
            _check_capacity(conn, engine, row)
            require_disk(engine.layout.evidence_dir, engine.config.storage)
            reset_states = ["RUNNING", "CANCELLED", "INTERRUPTED"] + (["FAILED", "TIMED_OUT"] if retry_failed else [])
            if reset_all:
                conn.execute(
                    "UPDATE work_units SET state='PENDING', result_sha256=NULL, result_json=NULL WHERE assessment_id=?",
                    (assessment_id,),
                )
            else:
                marks = _marks(reset_states)
                sql = f"UPDATE work_units SET state='PENDING' WHERE assessment_id=? AND state IN ({marks})"  # noqa: S608
                conn.execute(sql, (assessment_id, *reset_states))
            conn.execute(
                "UPDATE phase_executions SET state='INTERRUPTED', finished_at=? WHERE assessment_id=?"
                " AND state IN ('PENDING','READY','RUNNING','BLOCKED_APPROVAL','BLOCKED_DEPENDENCY')",
                (now_iso(), assessment_id),
            )
            conn.execute(
                "UPDATE workers SET state='LOST', ended_at=? WHERE assessment_id=? AND state IN ('STARTING','ACTIVE')",
                (now_iso(), assessment_id),
            )
            if new_manifest is not None:
                conn.execute(
                    "INSERT INTO authorization_manifests(id, assessment_id, sha256, content_json, valid_until,"
                    " created_at) VALUES (?,?,?,?,?,?)",
                    (
                        repo.new_id("man"),
                        assessment_id,
                        new_manifest[1],
                        new_manifest[0],
                        manifest.valid_until.isoformat() if manifest else None,
                        now_iso(),
                    ),
                )
            updates: dict[str, Any] = {
                "run_epoch": new_epoch,
                "stop_mode": None,
                "stop_requested_at": None,
                "grace_seconds": None,
                "cleanup_status": "not_applicable",
            }
            if reset_all:
                updates["snapshot_sha256"] = None
            if new_manifest is not None:
                updates["manifest_sha256"] = new_manifest[1]
            repo.transition_assessment(
                conn,
                assessment_id,
                A.QUEUED,
                reason="resume requested",
                actor=actor,
                expected_from=list(RESUMABLE_STATES),
                extra_updates=updates,
            )
            for n in notes:
                repo.append_event(conn, assessment_id, "warning", {"resume_note": n}, level="warning")
        if not foreground:
            _spawn(engine, conn, assessment_id, new_epoch, spawn)
        return repo.get_assessment(conn, assessment_id), notes
    finally:
        conn.close()


def _quarantine_snapshot(adir: Path) -> None:
    stamp = int(time.time())
    qdir = adir / "quarantine"
    ensure_private_dir(qdir)
    for name in ("snapshot", MANIFEST_NAME):
        src = adir / name
        if os.path.lexists(src):
            os.rename(src, qdir / f"{name}-{stamp}")


# ------------------------------------------------------------------------------ reconciliation


def reconcile(engine: Engine) -> list[dict[str, Any]]:
    reap_children()
    conn = engine.conn()
    try:
        ids = [
            r["id"]
            for r in conn.execute(
                f"SELECT id FROM assessments WHERE state IN ({_marks(RUNNER_EXPECTED_STATES)})",  # noqa: S608
                tuple(s.value for s in RUNNER_EXPECTED_STATES),
            )
        ]
        return [res for aid in ids if (res := reconcile_one(engine, conn, aid))]
    finally:
        conn.close()


def reconcile_one(engine: Engine, conn: sqlite3.Connection, assessment_id: str) -> dict[str, Any] | None:
    """Bring a single assessment's recorded state in line with the live process table."""
    from safe_framework.engine.runner import terminate_owned_processes

    row = repo.get_assessment(conn, assessment_id)
    state = A(row["state"])
    if state not in RUNNER_EXPECTED_STATES:
        return None
    epoch = int(row["run_epoch"])
    r = conn.execute("SELECT * FROM runners WHERE assessment_id=? AND run_epoch=?", (assessment_id, epoch)).fetchone()
    sup = engine.config.supervision
    if r is None:
        if state == A.QUEUED and (age_seconds(row["updated_at"]) or 0) < sup.runner_spawn_grace_seconds:
            return None
        alive = False
    else:
        ident = identity.from_row(r)
        alive = ident is not None and identity.validate_group(ident).verdict == identity.Verdict.VALID
        if (
            not alive
            and r["state"] == "starting"
            and ident is None
            and (age_seconds(r["started_at"]) or 0) < sup.runner_spawn_grace_seconds
        ):
            return None
    if alive:
        hb_age = age_seconds(r["heartbeat_at"]) if r is not None else None
        if hb_age is not None and hb_age > sup.stale_heartbeat_seconds:
            last = conn.execute(
                "SELECT created_at FROM events WHERE assessment_id=? AND type='warning' AND "
                "payload_json LIKE '%suspected_stall%' ORDER BY seq DESC LIMIT 1",
                (assessment_id,),
            ).fetchone()
            if last is None or (age_seconds(last["created_at"]) or 0) > sup.stale_heartbeat_seconds:
                repo.append_event(
                    conn,
                    assessment_id,
                    "warning",
                    {
                        "warning": "suspected_stall",
                        "detail": "runner process exists but its heartbeat"
                        f" is {hb_age:.0f}s old; process existence is not progress",
                    },
                    level="warning",
                )
                return {"assessment_id": assessment_id, "action": "suspected_stall"}
        return None
    # The runner is gone: clean up orphans, then record the truthful state.
    with write_tx(conn):
        if r is not None:
            conn.execute(
                "UPDATE runners SET state='lost', ended_at=coalesce(ended_at, ?) WHERE id=? AND state IN"
                " ('starting','active')",
                (now_iso(), r["id"]),
            )
            conn.execute(
                "UPDATE owned_processes SET state='exited', ended_at=? WHERE runner_id=? AND kind='runner'"
                " AND state='live'",
                (now_iso(), r["id"]),
            )
    remaining = terminate_owned_processes(conn, assessment_id, term_grace=sup.term_grace_seconds)
    with write_tx(conn):
        row = repo.get_assessment(conn, assessment_id)
        state = A(row["state"])
        if int(row["run_epoch"]) != epoch or state not in RUNNER_EXPECTED_STATES:
            return None  # changed concurrently
        conn.execute(
            "UPDATE workers SET state='LOST', ended_at=? WHERE assessment_id=? AND state IN ('STARTING','ACTIVE')",
            (now_iso(), assessment_id),
        )
        cleanup = "unverified" if remaining else "verified"
        if state in STOP_IN_PROGRESS:
            if state == A.STOP_REQUESTED:
                repo.transition_assessment(
                    conn,
                    assessment_id,
                    A.STOPPING,
                    reason="runner gone; reconciler stops",
                    actor="reconciler",
                    extra_updates={"cleanup_status": "pending"},
                )
            conn.execute(
                "UPDATE work_units SET state='CANCELLED' WHERE assessment_id=? AND state='RUNNING'", (assessment_id,)
            )
            if remaining:
                conn.execute("UPDATE assessments SET cleanup_status='unverified' WHERE id=?", (assessment_id,))
                repo.append_event(
                    conn, assessment_id, "cleanup", {"cleanup": "unverified", "remaining": remaining}, level="error"
                )
                return {"assessment_id": assessment_id, "action": "stop_cleanup_unverified"}
            repo.write_checkpoint(conn, assessment_id, epoch, "stopped (reconciled)")
            repo.transition_assessment(
                conn,
                assessment_id,
                A.STOPPED,
                reason="no owned processes remain",
                actor="reconciler",
                extra_updates={"cleanup_status": "verified"},
            )
            return {"assessment_id": assessment_id, "action": "stopped"}
        conn.execute(
            "UPDATE work_units SET state='INTERRUPTED' WHERE assessment_id=? AND state='RUNNING'", (assessment_id,)
        )
        conn.execute(
            "UPDATE phase_executions SET state='INTERRUPTED', finished_at=? WHERE assessment_id=? AND state='RUNNING'",
            (now_iso(), assessment_id),
        )
        repo.write_checkpoint(conn, assessment_id, epoch, "interrupted (reconciled)")
        repo.transition_assessment(
            conn,
            assessment_id,
            A.INTERRUPTED,
            reason="runner process is gone (crash, kill or reboot)",
            actor="reconciler",
            extra_updates={"cleanup_status": cleanup},
        )
        repo.append_event(
            conn,
            assessment_id,
            "reconciliation",
            {"action": "interrupted", "orphans_remaining": remaining},
            level="warning",
        )
        return {"assessment_id": assessment_id, "action": "interrupted"}


# ------------------------------------------------------------------------------ status

PHASE_ORDER_SQL = "SELECT * FROM phase_executions WHERE assessment_id=? ORDER BY ordinal, attempt"


def status_dict(engine: Engine, conn: sqlite3.Connection, assessment_id: str) -> dict[str, Any]:
    from safe_framework.engine.planner import PHASE_BY_KEY

    row = repo.get_assessment(conn, assessment_id)
    state = A(row["state"])
    sup = engine.config.supervision
    target = conn.execute("SELECT name FROM targets WHERE id=?", (row["target_id"],)).fetchone()
    r = conn.execute(
        "SELECT * FROM runners WHERE assessment_id=? AND run_epoch=?", (assessment_id, row["run_epoch"])
    ).fetchone()
    runner: dict[str, Any] | None = None
    alive = False
    if r is not None:
        ident = identity.from_row(r)
        alive = ident is not None and identity.validate_group(ident).verdict == identity.Verdict.VALID
        runner = {
            "pid": r["pid"],
            "state": r["state"],
            "identity_verified_alive": alive,
            "heartbeat_at": r["heartbeat_at"],
            "heartbeat_age_seconds": _round(age_seconds(r["heartbeat_at"])),
        }
    phases: dict[str, dict[str, Any]] = {}
    for p in conn.execute(PHASE_ORDER_SQL, (assessment_id,)):
        spec = PHASE_BY_KEY.get(p["phase_key"])
        phases[p["phase_key"]] = {
            "phase": p["phase_key"],
            "title": spec.title if spec else p["phase_key"],
            "state": p["state"],
            "attempt": p["attempt"],
            "availability": p["availability"],
            "simulated": p["availability"] == "simulated",
            "required": bool(p["required"]),
            "reason": p["reason"],
        }
    for u in conn.execute(
        "SELECT phase_key, state, count(*) n FROM work_units WHERE assessment_id=? GROUP BY phase_key, state",
        (assessment_id,),
    ):
        ph = phases.setdefault(u["phase_key"], {"phase": u["phase_key"], "state": "PENDING"})
        ph.setdefault("work_units", {})[u["state"]] = int(u["n"])
    workers = [
        {
            "worker_id": w["id"],
            "state": w["state"],
            "adapter": w["adapter"],
            "heartbeat_age_seconds": _round(age_seconds(w["heartbeat_at"])),
            "last_progress_age_seconds": _round(age_seconds(w["last_progress_at"])),
        }
        for w in conn.execute(
            "SELECT * FROM workers WHERE assessment_id=? AND state IN ('STARTING','ACTIVE')", (assessment_id,)
        )
    ]
    counts = repo.unit_counts(conn, assessment_id)
    total = sum(counts.values())
    progress_age = age_seconds(row["last_progress_at"])
    activity = _activity(
        state,
        alive,
        runner,
        progress_age,
        sup.stale_heartbeat_seconds,
        sup.stall_progress_seconds,
        row["cleanup_status"],
    )
    outcome_row = conn.execute(
        "SELECT * FROM assessment_outcomes WHERE assessment_id=? ORDER BY run_epoch DESC LIMIT 1", (assessment_id,)
    ).fetchone()
    outcome = None
    if outcome_row is not None:
        outcome = {
            "final_state": outcome_row["final_state"],
            "security_verdict": outcome_row["security_verdict"],
            "results_sha256": outcome_row["results_sha256"],
            "limitations": json.loads(outcome_row["limitations_json"]),
            "statistics": json.loads(outcome_row["statistics_json"]),
        }
    warnings = [
        repo.event_row_to_dict(e)
        for e in conn.execute(
            "SELECT * FROM events WHERE assessment_id=? AND level IN ('warning','error') ORDER BY seq DESC LIMIT 5",
            (assessment_id,),
        )
    ]
    return {
        "assessment_id": assessment_id,
        "target": target["name"] if target else None,
        "depth": row["depth"],
        "mode": row["mode"],
        # M6 fix: only simulated-mode assessments are simulated; static runs real scanners. The verdict stays
        # NOT_ASSESSED either way (no security verdict before M7 reporting).
        "simulated": row["mode"] == "simulated",
        "security_verdict": "NOT_ASSESSED",
        "state": state.value,
        "state_reason": row["state_reason"],
        "run_epoch": row["run_epoch"],
        "activity": activity,
        "cleanup_status": row["cleanup_status"],
        "created_at": row["created_at"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
        "last_progress_at": row["last_progress_at"],
        "last_progress_age_seconds": _round(progress_age),
        "work_units": {"completed": counts["SUCCEEDED"], "total": total, "by_state": counts},
        "phases": list(phases.values()),
        "runner": runner,
        "active_workers": workers,
        "outcome": outcome,
        "recent_warnings": warnings,
        "snapshot_commit": row["snapshot_commit"],
        "snapshot_sha256": row["snapshot_sha256"],
        "catalog_pins": pinned_catalogs(conn, assessment_id),
        "applicability_profile": _profile_ref(conn, assessment_id),
    }


def _profile_ref(conn: sqlite3.Connection, assessment_id: str) -> dict[str, str] | None:
    row = conn.execute(
        "SELECT profile_id, profile_version, profile_sha256 FROM assessment_profile_bindings WHERE assessment_id=?",
        (assessment_id,),
    ).fetchone()
    return dict(row) if row is not None else None


def _round(v: float | None) -> float | None:
    return None if v is None else round(v, 1)


def _activity(
    state: AssessmentState,
    alive: bool,
    runner: dict[str, Any] | None,
    progress_age: float | None,
    stale: float,
    stall: float,
    cleanup: str,
) -> dict[str, Any]:
    """Explicit activity indicator; never a percentage or ETA (UI-05/06)."""
    if state in (A.RUNNING, A.PREPARING):
        if not alive:
            return {"indicator": "runner_missing", "detail": "runner not verified alive; reconciliation pending"}
        hb_age = runner.get("heartbeat_age_seconds") if runner else None
        if hb_age is not None and hb_age > stale:
            return {"indicator": "suspected_stall", "detail": f"runner heartbeat {hb_age:.0f}s old"}
        if progress_age is not None and progress_age > stall:
            return {
                "indicator": "active_no_recent_progress",
                "detail": f"runner alive but no meaningful progress for {progress_age:.0f}s",
            }
        return {"indicator": "active", "detail": "runner alive; progress recorded recently"}
    mapping = {
        A.CREATED: ("not_started", "created; not started"),
        A.QUEUED: ("queued", "waiting for the runner to start"),
        A.WAITING_FOR_DEPENDENCY: ("waiting_for_dependency", "paused: a dependency (e.g. disk space) is unavailable"),
        A.WAITING_FOR_APPROVAL: ("waiting_for_approval", "paused until the owner decides"),
        A.STOP_REQUESTED: ("stopping", "stop requested; no new work is dispatched"),
        A.STOPPING: ("stopping", "stopping; cleanup " + cleanup),
        A.STOPPED: ("stopped", "stopped; resumable from checkpoint"),
        A.INTERRUPTED: ("interrupted", "interrupted; resumable from checkpoint"),
        A.FAILED: ("failed", "failed; see state reason"),
        A.COMPLETED: ("completed", "completed"),
        A.COMPLETED_WITH_LIMITATIONS: ("completed_with_limitations", "completed with limitations"),
    }
    ind, detail = mapping[state]
    return {"indicator": ind, "detail": detail}


def get_status(engine: Engine, assessment_id: str, *, reconcile_first: bool = True) -> dict[str, Any]:
    conn = engine.conn()
    try:
        if reconcile_first:
            reconcile_one(engine, conn, assessment_id)
        return status_dict(engine, conn, assessment_id)
    finally:
        conn.close()


def list_assessments(engine: Engine, *, limit: int = 50) -> list[dict[str, Any]]:
    conn = engine.conn()
    try:
        rows = conn.execute(
            "SELECT a.id, a.state, a.depth, a.mode, a.created_at, a.finished_at, t.name AS target FROM assessments a"
            " JOIN targets t ON t.id = a.target_id ORDER BY a.created_at DESC LIMIT ?",
            (max(1, min(limit, 500)),),
        ).fetchall()
        return [dict(r) | {"simulated": r["mode"] == "simulated"} for r in rows]
    finally:
        conn.close()


__all__ = [
    "Engine",
    "create_assessment",
    "get_status",
    "initialize",
    "list_assessments",
    "open_engine",
    "reconcile",
    "resume_assessment",
    "start_assessment",
    "stop_assessment",
]
