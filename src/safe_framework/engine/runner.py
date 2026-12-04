"""Assessment runner: one supervised process per assessment run (ADR-0011).

Responsibilities: claim the assessment for its ``run_epoch`` (duplicate runners are refused),
execute phases and work units with bounded parallelism, commit a durable checkpoint after every
work unit, supervise worker process groups (heartbeats, progress, timeouts, descendants that
leave their group), honour stop requests (no dispatch after ``STOP_REQUESTED``; SIGINT → grace →
SIGTERM → SIGKILL of owned groups only) and record an honest outcome.

Run as: ``python -m safe_framework.engine.runner --assessment ID --epoch N``.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import logging
import os
import signal
import sqlite3
import sys
import threading
import time
import traceback
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from pathlib import Path
from typing import Any

from safe_framework.adapters.base import (
    AdapterError,
    AdapterErrorClass,
    CancelToken,
    EvidenceRef,
    ProcessOutcome,
    ScannerAdapter,
    WorkContext,
    WorkResult,
)
from safe_framework.adapters.fake import SimulatedModelPhaseAdapter, SimulatedScannerAdapter
from safe_framework.config import SafeConfig
from safe_framework.engine.planner import PlannedPhase, build_plan, build_static_plan
from safe_framework.engine.snapshot import (
    HISTORY_DIR,
    create_history_view,
    create_snapshot,
    create_tree_snapshot,
    ensure_assessment_dirs,
    verify_snapshot,
)
from safe_framework.engine.states import (
    NO_DISPATCH_STATES,
    AssessmentState,
    Depth,
    PhaseState,
    WorkerState,
    WorkUnitState,
)
from safe_framework.errors import Conflict, IntegrityViolation, InvalidTransition, SafeError
from safe_framework.fsutil import (
    UnsafePath,
    ensure_private_dir,
    make_owned_tempdir,
    read_contained,
    remove_owned_tree,
    set_private_umask,
    write_contained,
)
from safe_framework.paths import Layout, resolve_evidence_dir, resolve_state_dir
from safe_framework.policy.manifest import ensure_current, parse_manifest
from safe_framework.policy.resources import QuotaTracker, below_reserve, require_disk
from safe_framework.policy.targets import get_target, verify_identity, verify_target
from safe_framework.redaction import redact_text
from safe_framework.scanners.adapters import ADAPTER_BY_ID, CheckRecord, Outcome, RawFinding, facts_for
from safe_framework.scanners.execution import Job
from safe_framework.scanners.findings import Enrichment, persist_scan
from safe_framework.scanners.interop import validate_cyclonedx
from safe_framework.scanners.orchestrate import run_adapter, scan_inputs
from safe_framework.standards import cvss4
from safe_framework.standards.store import CatalogStore, pinned_catalogs
from safe_framework.store import repo
from safe_framework.store.db import connect, write_tx
from safe_framework.supervision import identity, procinfo
from safe_framework.supervision.identity import ProcessIdentity
from safe_framework.supervision.spawn import BoundedReader, minimal_env, spawn_worker
from safe_framework.timeutil import now_iso

A = AssessmentState
U = WorkUnitState
log = logging.getLogger("safe.runner")

EXIT_OK = 0
EXIT_CLAIM_REFUSED = 6
EXIT_STOP_UNVERIFIED = 7


def result_digest(data: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


SERIAL_PHASES = frozenset({"secrets"})


class RunnerExit(Exception):
    """Internal control flow: stop executing phases."""


class Runner:
    def __init__(self, layout: Layout, assessment_id: str, epoch: int):
        self.layout = layout
        self.aid = assessment_id
        self.epoch = epoch
        self._local = threading.local()
        self._conns: list[sqlite3.Connection] = []
        self._conns_lock = threading.Lock()
        conn = self.db()
        row = repo.get_assessment(conn, assessment_id)
        cfg_row = conn.execute(
            "SELECT config_json FROM assessment_configs WHERE assessment_id = ?", (assessment_id,)
        ).fetchone()
        self.cfg = SafeConfig.model_validate_json(cfg_row["config_json"])
        self.depth = Depth(row["depth"])
        self.adir = layout.assessment_dir(assessment_id)
        self.cancel = CancelToken()
        self.stop_requested = False
        self.terminated_by_signal = False
        self.runner_id = repo.new_id("run")
        self.tmpdir: Path | None = None
        self.quota: QuotaTracker | None = None
        self.snapshot_sha256: str = row["snapshot_sha256"] or ""
        self._hb_stop = threading.Event()
        self._last_control_poll = 0.0
        self.simulation = self.cfg.simulation
        self.mode = str(row["mode"])
        self._enrichment: Any = None

    # ------------------------------------------------------------------ helpers
    def db(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is None:
            conn = connect(self.layout.db_file)
            self._local.conn = conn
            with self._conns_lock:
                self._conns.append(conn)
        return conn

    def close_connections(self) -> None:
        with self._conns_lock:
            for c in self._conns:
                c.close()
            self._conns.clear()
        self._local = threading.local()

    def event(
        self,
        type_: str,
        payload: dict[str, Any],
        *,
        level: str = "info",
        phase_execution_id: str | None = None,
        worker_id: str | None = None,
    ) -> None:
        repo.append_event(
            self.db(), self.aid, type_, payload, level=level, phase_execution_id=phase_execution_id, worker_id=worker_id
        )

    def fault_for(self, phase: str, unit: str) -> str | None:
        faults = self.simulation.faults
        return faults.get(f"{phase}/{unit}") or faults.get(f"*/{unit}") or faults.get(f"{phase}/*")

    def crash_point(self, fault: str | None, point: str) -> None:
        """Test-only fault injection: SIGKILL this runner (first run epoch only)."""
        if fault == f"crash_runner_{point}" and self.epoch == 1:
            log.warning("fault injection: runner SIGKILL at %s", point)
            os.kill(os.getpid(), signal.SIGKILL)

    def poll_control(self, *, force: bool = False) -> None:
        """Observe stop requests and epoch changes from the shared store."""
        now = time.monotonic()
        if not force and now - self._last_control_poll < 0.1:
            return
        self._last_control_poll = now
        row = repo.get_assessment(self.db(), self.aid)
        if int(row["run_epoch"]) != self.epoch:
            self.cancel.cancel("superseded by a newer run epoch")
            return
        if row["state"] in (A.STOP_REQUESTED.value, A.STOPPING.value):
            self.stop_requested = True
            if not self.cancel.cancelled:
                self.cancel.cancel("stop requested")

    def _stop_seen(self) -> bool:
        self.poll_control(force=True)
        return self.stop_requested

    def grace_seconds(self) -> float:
        row = repo.get_assessment(self.db(), self.aid)
        if row["stop_mode"] == "force":
            return 0.0
        g = row["grace_seconds"]
        return float(g) if g is not None else self.cfg.supervision.grace_seconds

    # ------------------------------------------------------------------ claim
    def claim(self) -> AssessmentState:
        me = identity.capture(os.getpid())
        if me is None:  # pragma: no cover - we are running
            raise SafeError("cannot determine own process identity")
        conn = self.db()
        with write_tx(conn):
            row = repo.get_assessment(conn, self.aid)
            if int(row["run_epoch"]) != self.epoch:
                raise Conflict("stale run epoch; another run superseded this runner", code="stale_epoch")
            state = A(row["state"])
            if state not in (A.QUEUED, A.STOP_REQUESTED):
                raise Conflict(f"assessment is {state.value}; runner refuses to start")
            for r in conn.execute(
                "SELECT * FROM runners WHERE assessment_id = ? AND state IN ('starting','active')", (self.aid,)
            ).fetchall():
                ident = identity.from_row(r)
                if r["pid"] == os.getpid() and r["run_epoch"] == self.epoch:
                    continue
                if ident is not None and identity.is_alive(ident):
                    raise Conflict("another runner for this assessment is alive; refusing duplicate", code="duplicate")
                conn.execute("UPDATE runners SET state='lost', ended_at=? WHERE id=?", (now_iso(), r["id"]))
            existing = conn.execute(
                "SELECT id FROM runners WHERE assessment_id=? AND run_epoch=?", (self.aid, self.epoch)
            ).fetchone()
            vals = me.to_row()
            if existing is not None:
                self.runner_id = existing["id"]
                conn.execute(
                    "UPDATE runners SET state='active', pid=?, pgid=?, sid=?, start_time=?, exe=?, boot_id=?, uid=?,"
                    " heartbeat_at=? WHERE id=?",
                    (
                        vals["pid"],
                        vals["pgid"],
                        vals["sid"],
                        vals["start_time"],
                        vals["exe"],
                        vals["boot_id"],
                        vals["uid"],
                        now_iso(),
                        self.runner_id,
                    ),
                )
            else:
                conn.execute(
                    "INSERT INTO runners(id, assessment_id, run_epoch, state, pid, pgid, sid, start_time, exe, boot_id,"
                    " uid, started_at, heartbeat_at) VALUES (?,?,?,'active',?,?,?,?,?,?,?,?,?)",
                    (
                        self.runner_id,
                        self.aid,
                        self.epoch,
                        vals["pid"],
                        vals["pgid"],
                        vals["sid"],
                        vals["start_time"],
                        vals["exe"],
                        vals["boot_id"],
                        vals["uid"],
                        now_iso(),
                        now_iso(),
                    ),
                )
            self._record_process(conn, me, kind="runner", worker_id=None)
            repo.append_event(
                conn,
                self.aid,
                "supervision",
                {
                    "action": "runner_claimed",
                    "runner_id": self.runner_id,
                    "pid": me.pid,
                    "pgid": me.pgid,
                    "run_epoch": self.epoch,
                },
            )
        return state

    def _record_process(
        self,
        conn: sqlite3.Connection,
        ident: ProcessIdentity,
        *,
        kind: str,
        worker_id: str | None,
        note: str | None = None,
        argv: list[str] | None = None,
    ) -> int:
        cur = conn.execute(
            "INSERT INTO owned_processes(assessment_id, runner_id, worker_id, kind, pid, pgid, sid, start_time, exe,"
            " boot_id, uid, argv_sha256, state, created_at, note) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'live',?,?)",
            (
                self.aid,
                self.runner_id,
                worker_id,
                kind,
                ident.pid,
                ident.pgid,
                ident.sid,
                ident.start_time,
                ident.exe,
                ident.boot_id,
                ident.uid,
                hashlib.sha256("\0".join(argv).encode()).hexdigest() if argv else None,
                now_iso(),
                note,
            ),
        )
        return int(cur.lastrowid or 0)

    # ------------------------------------------------------------------ heartbeat
    def _heartbeat_loop(self) -> None:
        conn = connect(self.layout.db_file)
        interval = self.cfg.supervision.heartbeat_interval_seconds
        last_event = time.monotonic()
        last_tick = time.monotonic()
        try:
            while not self._hb_stop.wait(interval):
                now = time.monotonic()
                gap = now - last_tick
                last_tick = now
                try:
                    with write_tx(conn):
                        conn.execute("UPDATE runners SET heartbeat_at=? WHERE id=?", (now_iso(), self.runner_id))
                    if gap > max(3 * interval, interval + 10):
                        repo.append_event(
                            conn,
                            self.aid,
                            "warning",
                            {"warning": "host_suspended_or_stalled", "gap_seconds": round(gap, 1)},
                            level="warning",
                        )
                    if now - last_event >= self.cfg.supervision.heartbeat_event_interval_seconds:
                        last_event = now
                        repo.append_event(
                            conn,
                            self.aid,
                            "heartbeat",
                            {"runner_id": self.runner_id, "units": repo.unit_counts(conn, self.aid)},
                            level="debug",
                        )
                except Exception:
                    log.exception("heartbeat failure")
        finally:
            conn.close()

    # ------------------------------------------------------------------ main
    def run(self, *, foreground: bool = False, install_signals: bool = True) -> int:
        try:
            state = self.claim()
        except Conflict as exc:
            log.error("claim refused: %s", exc.message)
            return EXIT_CLAIM_REFUSED
        if install_signals and threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGTERM, self._on_sigterm)
            # Background runners live in their own session and ignore SIGINT; a foreground run
            # (``safe assess --foreground``) treats Ctrl-C as an interruption (resumable).
            signal.signal(signal.SIGINT, self._on_sigterm if foreground else signal.SIG_IGN)
        hb = threading.Thread(target=self._heartbeat_loop, name="heartbeat", daemon=True)
        hb.start()
        try:
            if state == A.STOP_REQUESTED:
                return self.finish_stop()
            return self._execute()
        except Conflict as exc:
            if exc.error_code == "stale_epoch":
                log.warning("runner superseded: %s", exc.message)
                return EXIT_CLAIM_REFUSED
            raise
        finally:
            self._hb_stop.set()
            hb.join(timeout=5)
            self._cleanup_tmp()
            try:
                with write_tx(self.db()):
                    self.db().execute(
                        "UPDATE runners SET state='exited', ended_at=?, exit_reason=? WHERE id=?",
                        (now_iso(), "signal" if self.terminated_by_signal else "normal", self.runner_id),
                    )
                    self.db().execute(
                        "UPDATE owned_processes SET state='exited', ended_at=? WHERE runner_id=? AND kind='runner'",
                        (now_iso(), self.runner_id),
                    )
            except Exception:
                log.exception("could not record runner exit")
            self.close_connections()

    def _on_sigterm(self, _sig: int, _frame: object) -> None:
        self.terminated_by_signal = True
        self.cancel.cancel("runner received SIGTERM")

    def _execute(self) -> int:
        conn = self.db()
        repo.transition_assessment(
            conn,
            self.aid,
            A.PREPARING,
            reason="runner started",
            actor="runner",
            expected_epoch=self.epoch,
            expected_from=[A.QUEUED],
        )
        ensure_assessment_dirs(self.adir)
        self.tmpdir = make_owned_tempdir(self.adir / "tmp", f"e{self.epoch}-")
        self.quota = QuotaTracker(self.adir, self.cfg.storage.assessment_quota_bytes)
        plan = (
            build_static_plan(self.depth, self._capabilities())
            if self.mode == "static"
            else build_plan(self.depth, self.simulation)
        )
        self._materialize_plan(plan)
        if self.simulation.crash_runner_after_prepare and self.epoch == 1:
            os.kill(os.getpid(), signal.SIGKILL)
        failed_phase: str | None = None
        try:
            for pp in plan:
                if pp.spec.ordinal > 2:
                    self._enter_running()  # PREPARING ends once preflight and snapshot are done
                outcome = self.run_phase(pp)
                if outcome == "cancelled":
                    raise RunnerExit
                if outcome == "failed" and pp.spec.required:
                    failed_phase = pp.spec.key
                    break
            if failed_phase is None:
                self._enter_running()
        except (RunnerExit, InvalidTransition):
            pass  # a concurrent stop request changed the state; handled below
        self.poll_control(force=True)
        if self.stop_requested:
            return self.finish_stop()
        if self.cancel.cancelled:
            return self._finish_interrupted(self.cancel.reason)
        try:
            return self._finish(plan, failed_phase)
        except InvalidTransition:
            if self._stop_seen():
                return self.finish_stop()
            raise

    def _state(self) -> AssessmentState:
        return A(repo.get_assessment(self.db(), self.aid)["state"])

    def _enter_running(self) -> None:
        if self._state() == A.PREPARING:
            repo.transition_assessment(
                self.db(),
                self.aid,
                A.RUNNING,
                reason="snapshot and plan ready",
                actor="runner",
                expected_epoch=self.epoch,
                expected_from=[A.PREPARING],
            )

    def _materialize_plan(self, plan: list[PlannedPhase]) -> None:
        conn = self.db()
        with write_tx(conn):
            repo.assert_epoch(conn, self.aid, self.epoch)
            for pp in plan:
                for u in pp.units:
                    conn.execute(
                        "INSERT OR IGNORE INTO work_units(id, assessment_id, phase_key, unit_key, ordinal, adapter,"
                        " state, attempts, simulated) VALUES (?,?,?,?,?,?,'PENDING',0,?)",
                        (repo.new_id("wu"), self.aid, pp.spec.key, u.unit_key, u.ordinal, u.adapter, int(u.simulated)),
                    )
            repo.append_event(
                conn,
                self.aid,
                "log",
                {
                    "message": "plan materialized",
                    "phases": [
                        {"phase": pp.spec.key, "availability": pp.availability, "units": len(pp.units)} for pp in plan
                    ],
                },
            )

    # ------------------------------------------------------------------ phases
    def run_phase(self, pp: PlannedPhase) -> str:
        conn = self.db()
        key = pp.spec.key
        prev = conn.execute(
            "SELECT * FROM phase_executions WHERE assessment_id=? AND phase_key=? ORDER BY attempt DESC LIMIT 1",
            (self.aid, key),
        ).fetchone()
        if pp.availability in ("not_available", "not_authorized"):
            if prev is None:
                self._new_phase_execution(pp, prev, PhaseState.SKIPPED, pp.reason)
            return "skipped"
        units = conn.execute(
            "SELECT * FROM work_units WHERE assessment_id=? AND phase_key=? ORDER BY ordinal", (self.aid, key)
        ).fetchall()
        always_rerun = key == "preflight"  # checks are re-evaluated on every run (revalidation)
        pending = [u for u in units if always_rerun or u["state"] == U.PENDING.value]
        # Units that already failed (and were not reset with --retry-failed) keep their outcome.
        settled_failures = {
            u["unit_key"]: ("timed_out" if u["state"] == U.TIMED_OUT.value else "failed")
            for u in units
            if not always_rerun and u["state"] in (U.FAILED.value, U.TIMED_OUT.value)
        }
        if not pending and not settled_failures:
            if prev is not None and prev["state"] in (PhaseState.SUCCEEDED.value, PhaseState.SUCCEEDED_WITH_GAPS.value):
                return "succeeded"
            pex = self._new_phase_execution(pp, prev, PhaseState.RUNNING, "all work units complete at checkpoint")
            self._finish_phase(pex, PhaseState.SUCCEEDED, "completed from checkpoint")
            return "succeeded"
        self.poll_control(force=True)
        if self.cancel.cancelled:
            return "cancelled"
        pex = self._new_phase_execution(pp, prev, PhaseState.RUNNING, pp.reason)
        results = {**settled_failures, **self._dispatch(pex, pp, pending)}
        if any(r == "cancelled" for r in results.values()) or self.cancel.cancelled:
            self._finish_phase(pex, PhaseState.CANCELLED, self.cancel.reason or "cancelled")
            return "cancelled"
        failed = [k for k, r in results.items() if r in ("failed", "timed_out")]
        if failed:
            if pp.spec.required:
                self._finish_phase(pex, PhaseState.FAILED, f"work units failed: {', '.join(sorted(failed))}")
                return "failed"
            self._finish_phase(pex, PhaseState.SUCCEEDED_WITH_GAPS, f"optional units failed: {', '.join(failed)}")
            return "gaps"
        self._finish_phase(pex, PhaseState.SUCCEEDED, "simulated" if pp.availability == "simulated" else "ok")
        return "succeeded"

    def _new_phase_execution(self, pp: PlannedPhase, prev: sqlite3.Row | None, state: PhaseState, reason: str) -> str:
        conn = self.db()
        pex = repo.new_id("phx")
        attempt = (int(prev["attempt"]) + 1) if prev is not None else 1
        with write_tx(conn):
            repo.assert_epoch(conn, self.aid, self.epoch)
            now = now_iso()
            conn.execute(
                "INSERT INTO phase_executions(id, assessment_id, phase_key, ordinal, attempt, previous_execution_id,"
                " state, required, availability, run_epoch, reason, started_at, finished_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    pex,
                    self.aid,
                    pp.spec.key,
                    pp.spec.ordinal,
                    attempt,
                    prev["id"] if prev is not None else None,
                    state.value,
                    int(pp.spec.required),
                    pp.availability,
                    self.epoch,
                    reason,
                    now,
                    now if state == PhaseState.SKIPPED else None,
                ),
            )
            repo.append_event(
                conn,
                self.aid,
                "phase",
                {
                    "phase": pp.spec.key,
                    "state": state.value,
                    "attempt": attempt,
                    "availability": pp.availability,
                    "simulated": pp.availability == "simulated",
                    "reason": reason,
                },
                phase_execution_id=pex,
            )
        return pex

    def _finish_phase(self, pex: str, state: PhaseState, reason: str) -> None:
        conn = self.db()
        with write_tx(conn):
            row = conn.execute("SELECT phase_key, availability FROM phase_executions WHERE id=?", (pex,)).fetchone()
            conn.execute(
                "UPDATE phase_executions SET state=?, reason=?, finished_at=? WHERE id=?",
                (state.value, reason[:500], now_iso(), pex),
            )
            repo.append_event(
                conn,
                self.aid,
                "phase",
                {
                    "phase": row["phase_key"],
                    "state": state.value,
                    "reason": reason,
                    "simulated": row["availability"] == "simulated",
                },
                level="error" if state == PhaseState.FAILED else "info",
                phase_execution_id=pex,
            )

    def _dispatch(self, pex: str, pp: PlannedPhase, units: list[sqlite3.Row]) -> dict[str, str]:
        # The secrets phase runs its units one at a time: the gitleaks adapter scans a hard-linked view of the
        # snapshot (no copy), so while it runs the snapshot files are multiply linked, and the snapshot
        # verification of any concurrent unit (correctly) refuses multiply-linked files (M7, history scanning).
        serial = pp.spec.kind == "builtin" or (self.mode == "static" and pp.spec.key in SERIAL_PHASES)
        n = 1 if serial else self.cfg.concurrency.workers_per_runner
        results: dict[str, str] = {}
        queue = list(units)
        futures: dict[Future[str], str] = {}
        with ThreadPoolExecutor(max_workers=n, thread_name_prefix=f"unit-{pp.spec.key}") as pool:
            while queue or futures:
                self.poll_control()
                while queue and len(futures) < n and not self.cancel.cancelled:
                    if not self._wait_for_disk():
                        break
                    u = queue.pop(0)
                    futures[pool.submit(self._run_unit_safely, pex, pp, u["id"])] = u["unit_key"]
                if self.cancel.cancelled:
                    queue.clear()  # LC-08: nothing further is dispatched
                if not futures:
                    continue
                done, _ = wait(list(futures), timeout=0.1, return_when=FIRST_COMPLETED)
                for f in done:
                    results[futures.pop(f)] = f.result()
        return results

    def _wait_for_disk(self) -> bool:
        """Pause dispatch (WAITING_FOR_DEPENDENCY) while free space is below the reserve."""
        if not below_reserve(self.layout.evidence_dir, self.cfg.storage):
            return True
        conn = self.db()
        state = self._state()
        if state == A.RUNNING:
            repo.transition_assessment(
                conn,
                self.aid,
                A.WAITING_FOR_DEPENDENCY,
                reason="free disk space below the configured reserve",
                actor="runner",
                expected_epoch=self.epoch,
            )
        while below_reserve(self.layout.evidence_dir, self.cfg.storage):
            self.poll_control(force=True)
            if self.cancel.cancelled:
                return False
            self.cancel.wait(self.cfg.supervision.disk_wait_poll_seconds)
        if self._state() == A.WAITING_FOR_DEPENDENCY:
            repo.transition_assessment(
                conn,
                self.aid,
                A.RUNNING,
                reason="free disk space available again",
                actor="runner",
                expected_epoch=self.epoch,
            )
        return True

    # ------------------------------------------------------------------ work units
    def _run_unit_safely(self, pex: str, pp: PlannedPhase, unit_id: str) -> str:
        try:
            return self._run_unit(pex, pp, unit_id)
        except Conflict as exc:
            log.warning("unit %s: %s", unit_id, exc.message)
            self.cancel.cancel(exc.message)
            return "cancelled"
        except Exception:  # noqa: BLE001 - a unit failure must not kill the runner
            log.error("unit %s crashed: %s", unit_id, redact_text(traceback.format_exc()))
            self._mark_unit(unit_id, U.FAILED, error="internal error in runner (see runner log)")
            return "failed"

    def _run_unit(self, pex: str, pp: PlannedPhase, unit_id: str) -> str:
        conn = self.db()
        row = conn.execute("SELECT * FROM work_units WHERE id=?", (unit_id,)).fetchone()
        fault = self.fault_for(pp.spec.key, row["unit_key"])
        max_attempts = self.cfg.supervision.max_attempts
        while True:
            self.poll_control(force=True)
            if self.cancel.cancelled:
                return "cancelled"
            self.crash_point(fault, "before")
            try:
                attempt = self._start_unit(unit_id, pex)
            except AdapterError as exc:
                if exc.error_class != AdapterErrorClass.CANCELLED:
                    raise
                # A stop or pause won the race against dispatch: the refusing transaction rolled back, so the
                # unit was never started and stays PENDING for a later resume (it must not be marked FAILED).
                log.info("unit %s not started: %s", unit_id, exc.message)
                return "cancelled"
            host = UnitHost(self, unit_id, row["phase_key"], row["unit_key"], row["adapter"], fault)
            ctx = WorkContext(
                assessment_id=self.aid,
                work_unit_id=unit_id,
                phase_key=row["phase_key"],
                unit_key=row["unit_key"],
                unit_index=int(row["ordinal"]),
                attempt=attempt,
                snapshot_sha256=self.snapshot_sha256,
                simulation=self.simulation,
                fault=fault,
                timeout_s=self.cfg.supervision.work_unit_timeout_seconds,
                host=host,
            )
            try:
                result = self._invoke(pp, ctx)
            except AdapterError as exc:
                if exc.error_class == AdapterErrorClass.CANCELLED:
                    self._mark_unit(unit_id, U.CANCELLED, error=exc.message)
                    return "cancelled"
                final_state = U.TIMED_OUT if exc.error_class == AdapterErrorClass.TIMEOUT else U.FAILED
                if exc.retryable and attempt < max_attempts:
                    self.event(
                        "work_unit",
                        {
                            "phase": row["phase_key"],
                            "unit": row["unit_key"],
                            "attempt": attempt,
                            "state": "RETRYING",
                            "error": exc.message,
                            "error_class": exc.error_class.value,
                        },
                        level="warning",
                        phase_execution_id=pex,
                    )
                    self._mark_unit(unit_id, U.PENDING, error=exc.message)
                    if self.cancel.wait(self.cfg.supervision.retry_backoff_seconds * attempt):
                        continue
                    continue
                self._mark_unit(unit_id, final_state, error=exc.message)
                return "timed_out" if final_state == U.TIMED_OUT else "failed"
            except SafeError as exc:
                self._mark_unit(unit_id, U.FAILED, error=exc.message)
                return "failed"
            self._commit_unit(unit_id, pex, result)
            self.crash_point(fault, "after")
            return "succeeded"

    def _invoke(self, pp: PlannedPhase, ctx: WorkContext) -> WorkResult:
        if pp.spec.key == "preflight":
            return self._preflight(ctx)
        if pp.spec.key == "snapshot":
            return self._snapshot(ctx)
        unit_adapter = self.db().execute("SELECT adapter FROM work_units WHERE id=?", (ctx.work_unit_id,)).fetchone()
        if unit_adapter is not None and str(unit_adapter["adapter"]).startswith("scan:"):
            return self._scan(ctx, str(unit_adapter["adapter"])[5:])
        adapter: ScannerAdapter
        adapter = SimulatedModelPhaseAdapter(self.cfg.ai) if pp.spec.kind == "model" else SimulatedScannerAdapter()
        return adapter.run(ctx)

    def _start_unit(self, unit_id: str, pex: str) -> int:
        conn = self.db()
        with write_tx(conn):
            row = repo.assert_epoch(conn, self.aid, self.epoch)
            if row["state"] in {s.value for s in NO_DISPATCH_STATES}:
                raise AdapterError(AdapterErrorClass.CANCELLED, "assessment no longer accepts work")
            u = conn.execute("SELECT * FROM work_units WHERE id=?", (unit_id,)).fetchone()
            attempt = int(u["attempts"]) + 1
            conn.execute(
                "UPDATE work_units SET state='RUNNING', attempts=?, started_at=?, finished_at=NULL, error=NULL,"
                " last_phase_execution_id=?, run_epoch=? WHERE id=?",
                (attempt, now_iso(), pex, self.epoch, unit_id),
            )
            repo.append_event(
                conn,
                self.aid,
                "work_unit",
                {
                    "phase": u["phase_key"],
                    "unit": u["unit_key"],
                    "state": "RUNNING",
                    "attempt": attempt,
                    "simulated": bool(u["simulated"]),
                },
                phase_execution_id=pex,
            )
        return attempt

    def _mark_unit(self, unit_id: str, state: WorkUnitState, *, error: str | None = None) -> None:
        conn = self.db()
        with write_tx(conn):
            u = conn.execute("SELECT * FROM work_units WHERE id=?", (unit_id,)).fetchone()
            conn.execute(
                "UPDATE work_units SET state=?, error=?, finished_at=? WHERE id=?",
                (state.value, (error or "")[:500] or None, now_iso(), unit_id),
            )
            repo.append_event(
                conn,
                self.aid,
                "work_unit",
                {
                    "phase": u["phase_key"],
                    "unit": u["unit_key"],
                    "state": state.value,
                    "attempt": u["attempts"],
                    "error": error,
                },
                level="warning" if state in (U.FAILED, U.TIMED_OUT) else "info",
                phase_execution_id=u["last_phase_execution_id"],
            )

    def _commit_unit(self, unit_id: str, pex: str, result: WorkResult) -> None:
        """Commit result + progress + checkpoint atomically (the durable checkpoint, LC-04)."""
        conn = self.db()
        digest = result_digest(result.data)
        with write_tx(conn):
            repo.assert_epoch(conn, self.aid, self.epoch)
            u = conn.execute("SELECT * FROM work_units WHERE id=?", (unit_id,)).fetchone()
            now = now_iso()
            conn.execute(
                "UPDATE work_units SET state='SUCCEEDED', result_sha256=?, result_json=?, finished_at=?, error=NULL"
                " WHERE id=?",
                (digest, repo.dumps(result.data), now, unit_id),
            )
            conn.execute("UPDATE assessments SET last_progress_at=?, updated_at=? WHERE id=?", (now, now, self.aid))
            if "scan" in result.data:
                self._persist_scan(conn, unit_id, result.data["scan"])
            repo.append_event(
                conn,
                self.aid,
                "work_unit",
                {
                    "phase": u["phase_key"],
                    "unit": u["unit_key"],
                    "state": "SUCCEEDED",
                    "attempt": u["attempts"],
                    "simulated": result.simulated,
                    "result_sha256": digest,
                },
                phase_execution_id=pex,
            )
            repo.write_checkpoint(conn, self.aid, self.epoch, f"unit {u['phase_key']}/{u['unit_key']} succeeded")

    def _capabilities(self) -> frozenset[str] | None:
        """The owner's discipline selection recorded at creation (None: every applicable discipline)."""
        conn = self.db()
        row = conn.execute(
            "SELECT capabilities_json FROM assessment_selections WHERE assessment_id=?", (self.aid,)
        ).fetchone()
        if row is None or row["capabilities_json"] is None:
            return None
        return frozenset(json.loads(row["capabilities_json"]))

    # ------------------------------------------------------------------ scanners (M3)
    def _scan(self, ctx: WorkContext, adapter_id: str) -> WorkResult:
        """Run one sandboxed scanner over the verified, read-only snapshot."""
        conn = self.db()
        row = repo.get_assessment(conn, self.aid)
        target = get_target(conn, row["target_id"])
        verify_snapshot(self.adir, self.snapshot_sha256, self.cfg.storage.max_file_bytes)
        adapter = ADAPTER_BY_ID[adapter_id]
        facts = facts_for(self.adir / "snapshot", target.kind)
        job_dir = self.adir / "scans" / f"{adapter_id}-e{self.epoch}-a{ctx.attempt}-{repo.new_id('job')[4:]}"
        ensure_private_dir(self.adir / "scans")

        def run_job(job: Job) -> tuple[list[dict[str, Any]], bool, bool]:
            out = ctx.host.run_process(job.worker_argv(), timeout_s=min(job.limits.wall_seconds, ctx.timeout_s))
            return out.records, out.termination == "timeout", out.termination == "cancelled"

        run = run_adapter(adapter, self.layout, facts, job_dir, run_job)
        verify_snapshot(self.adir, self.snapshot_sha256, self.cfg.storage.max_file_bytes)  # scanners cannot modify it
        if run.outcome == Outcome.CANCELLED:
            raise AdapterError(AdapterErrorClass.CANCELLED, run.result.reason)
        evidence_ids: list[str] = []
        for name, path in sorted(run.result.raw_files.items()):
            ref = ctx.host.store_evidence(
                f"{adapter_id}-{name}",
                path.read_bytes(),
                kind="scanner_output",
                sensitivity="confidential",
                simulated=False,
            )
            evidence_ids.append(ref.evidence_id)
        coverage = dict(run.result.coverage)
        sbom = run.result.artifacts.get("sbom")
        if sbom is not None:
            try:
                errors = validate_cyclonedx(self.layout, json.loads(sbom.read_bytes()))
                coverage["sbom_schema_validation"] = (
                    "valid (CycloneDX 1.7 official schema)" if not errors else errors[:5]
                )
            except SafeError as exc:
                coverage["sbom_schema_validation"] = f"not validated: {exc.message}"
        limitations = (
            []
            if run.outcome in (Outcome.SUCCEEDED_CLEAN, Outcome.SUCCEEDED_FINDINGS)
            else [f"{ctx.phase_key}/{adapter_id}: {run.outcome.value} ({run.result.reason})"]
        )
        return WorkResult(
            data={
                "scan": {
                    "adapter_id": adapter_id,
                    "tool_id": run.tool_id,
                    "tool_version": run.tool_version,
                    "tool_sha256": run.tool_sha256,
                    "outcome": run.outcome.value,
                    "reason": run.result.reason,
                    "coverage": coverage,
                    "inputs": run.inputs,
                    "evidence_ids": evidence_ids,
                    "findings": [dataclasses.asdict(f) for f in run.result.findings],
                    "checks": [dataclasses.asdict(c) for c in run.result.checks],
                }
            },
            simulated=False,
            limitations=limitations,
            evidence_ids=evidence_ids,
        )

    def _enrichment_for(self, conn: sqlite3.Connection) -> Enrichment:
        if self._enrichment is None:
            store = CatalogStore(self.layout.state_dir)
            cwe = None
            for pin in pinned_catalogs(conn, self.aid):
                if pin["catalog_id"] == "mitre-cwe":
                    cwe = store.load(conn, "mitre-cwe", pin["version"])
            tables = None
            trow = conn.execute(
                "SELECT version FROM standards_catalogs WHERE catalog_id='first-cvss-v4-tables' AND synthetic=0"
                " ORDER BY imported_at DESC LIMIT 1"
            ).fetchone()
            if trow is not None:
                cat = store.load(conn, "first-cvss-v4-tables", trow["version"])
                tables = cvss4.CvssTables.from_catalog_data(cat.data, source=f"{cat.catalog_id}@{cat.version}")
            osv = scan_inputs(self.layout)[1].get("osv-db")
            self._enrichment = Enrichment(cwe, tables, str(osv.get("version")) if isinstance(osv, dict) else None)
        result: Enrichment = self._enrichment
        return result

    def _persist_scan(self, conn: sqlite3.Connection, unit_id: str, scan: dict[str, Any]) -> None:
        run_id = repo.new_id("scn")
        conn.execute(
            "INSERT INTO scanner_runs(id, assessment_id, work_unit_id, run_epoch, adapter_id, tool_id, tool_version,"
            " tool_sha256, inputs_json, outcome, reason, coverage_json, evidence_ids_json, sandbox_profile_sha256,"
            " snapshot_sha256, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                run_id,
                self.aid,
                unit_id,
                self.epoch,
                scan["adapter_id"],
                scan["tool_id"],
                scan["tool_version"],
                scan["tool_sha256"],
                repo.dumps(scan["inputs"]),
                scan["outcome"],
                scan["reason"][:500],
                repo.dumps(scan["coverage"]),
                repo.dumps(scan["evidence_ids"]),
                (scan["inputs"] or {}).get("sandbox_profile_sha256"),
                self.snapshot_sha256,
                now_iso(),
            ),
        )
        findings = [
            RawFinding(
                **{
                    **f,
                    **{
                        k: tuple(f[k]) if k != "cvss_vectors" else tuple(tuple(x) for x in f[k])
                        for k in ("cwe_claimed", "cve", "advisories", "cvss_vectors")
                    },
                }
            )
            for f in scan["findings"]
        ]
        checks = [CheckRecord(**c) for c in scan["checks"]]
        persist_scan(
            conn,
            assessment_id=self.aid,
            run_id=run_id,
            findings=findings,
            checks=checks,
            evidence_id=scan["evidence_ids"][0] if scan["evidence_ids"] else None,
            enrichment=self._enrichment_for(conn),
        )

    # ------------------------------------------------------------------ builtin phases
    def _preflight(self, ctx: WorkContext) -> WorkResult:
        conn = self.db()
        row = repo.get_assessment(conn, self.aid)
        disk = require_disk(self.layout.evidence_dir, self.cfg.storage)
        target = get_target(conn, row["target_id"])
        verify_target(target)
        identity = verify_identity(conn, target, self.aid)  # TGT-09: re-verified immediately before execution
        manifest_state = "none"
        mrow = conn.execute(
            "SELECT content_json, sha256 FROM authorization_manifests WHERE assessment_id=?"
            " ORDER BY created_at DESC LIMIT 1",
            (self.aid,),
        ).fetchone()
        if mrow is not None:
            manifest = parse_manifest(json.loads(mrow["content_json"]))
            ensure_current(manifest)
            manifest_state = "current"
        ctx.host.emit("resource", {"check": "disk_preflight", "ok": disk.ok, "detail": disk.message})
        return WorkResult(
            data={
                "disk_ok": True,
                "target_verified": True,
                "target_kind": target.kind,
                "target_identity_sha256": target.identity_sha256 if identity is not None else None,
                "manifest": manifest_state,
                "config_sha256": row["config_sha256"],
            },
            simulated=False,
        )

    def _snapshot(self, ctx: WorkContext) -> WorkResult:
        conn = self.db()
        row = repo.get_assessment(conn, self.aid)
        target = get_target(conn, row["target_id"])
        snap_dir = self.adir / "snapshot"
        if row["snapshot_sha256"]:
            verify_snapshot(self.adir, row["snapshot_sha256"], self.cfg.storage.max_file_bytes)
            self.snapshot_sha256 = row["snapshot_sha256"]
            self._history(ctx, target, row)
            return WorkResult(
                data={
                    "snapshot_sha256": row["snapshot_sha256"],
                    "commit": row["snapshot_commit"],
                    "reused_verified": True,
                },
                simulated=False,
            )
        if os.path.lexists(snap_dir):  # incomplete snapshot from an interrupted run: quarantine, never reuse
            dest = self.adir / "quarantine" / f"snapshot-incomplete-{int(time.time())}"
            os.rename(snap_dir, dest)
            ctx.host.emit("warning", {"warning": "incomplete snapshot quarantined", "path": dest.name}, level="warning")
        assert self.quota is not None  # noqa: S101
        repo_path = verify_target(target)
        if target.kind in ("artifact", "container_image"):
            res = create_tree_snapshot(
                repo_path,
                self.adir,
                self.quota,
                self.cfg.storage.max_file_bytes,
                label={"target_kind": target.kind, "identity": target.identity},
            )
        else:
            res = create_snapshot(
                repo_path, row["snapshot_commit"], self.adir, self.quota, self.cfg.storage.max_file_bytes
            )
        with write_tx(conn):
            repo.assert_epoch(conn, self.aid, self.epoch)
            conn.execute("UPDATE assessments SET snapshot_sha256=? WHERE id=?", (res.sha256, self.aid))
        self.snapshot_sha256 = res.sha256
        ctx.host.emit("log", {"message": "snapshot created", **res.summary()})
        self._history(ctx, target, row)
        return WorkResult(
            data={
                "snapshot_sha256": res.sha256,
                "commit": row["snapshot_commit"],
                "files": res.files,
                "skipped": len(res.skipped),
            },
            simulated=False,
        )

    def _history(self, ctx: WorkContext, target: Any, row: sqlite3.Row) -> None:
        """Git-history view for secret scanning (M7): static mode, repository targets, secrets selected."""
        caps = self._capabilities()
        if self.mode != "static" or target.kind in ("artifact", "container_image"):
            return
        if caps is not None and "secrets" not in caps:
            return
        hist = self.adir / HISTORY_DIR
        if (hist / "manifest.json").is_file():
            return  # complete view from an earlier epoch (read-only)
        if os.path.lexists(hist):  # incomplete view from an interrupted run: quarantine, never reuse
            os.rename(hist, self.adir / "quarantine" / f"history-incomplete-{int(time.time())}")
        assert self.quota is not None  # noqa: S101
        view = create_history_view(
            verify_target(target), row["snapshot_commit"], self.adir, self.quota, self.cfg.storage.max_file_bytes
        )
        ctx.host.emit("log", {"message": "git history view created", **view.summary()})

    # ------------------------------------------------------------------ endings
    def _finish(self, plan: list[PlannedPhase], failed_phase: str | None) -> int:
        conn = self.db()
        limitations: list[str] = []
        for pp in plan:
            if pp.availability == "simulated":
                limitations.append(
                    f"{pp.spec.key}: simulated (no security analysis; planned {pp.spec.planned_milestone})"
                )
            elif pp.availability in ("not_available", "not_authorized"):
                limitations.append(f"{pp.spec.key}: NOT TESTED ({pp.reason})")
        gaps = conn.execute(
            "SELECT phase_key FROM phase_executions WHERE assessment_id=? AND state=?",
            (self.aid, PhaseState.SUCCEEDED_WITH_GAPS.value),
        ).fetchall()
        limitations += [f"{g['phase_key']}: completed with gaps" for g in gaps]
        if self.mode == "static":
            for r in conn.execute(
                "SELECT adapter_id, outcome, reason FROM scanner_runs WHERE assessment_id=? AND run_epoch=?"
                " ORDER BY adapter_id",
                (self.aid, self.epoch),
            ):
                if r["outcome"] not in ("succeeded_clean", "succeeded_findings"):
                    limitations.append(f"{r['adapter_id']}: {r['outcome']} ({r['reason']})")
            limitations.append(
                "static analysis only: no AI review, no dynamic testing; scanner results never establish that a "
                "requirement is met (security_verdict NOT_ASSESSED until M7 gate policies)"
            )
        if failed_phase is not None:
            final = A.FAILED
            reason = f"required phase {failed_phase} failed"
        elif limitations:
            final = A.COMPLETED_WITH_LIMITATIONS
            reason = "finished with limitations (simulated or untested phases)"
        else:
            final = A.COMPLETED
            reason = "all required phases succeeded"
        stats = statistics(conn, self.aid)
        with write_tx(conn):
            repo.transition_assessment(
                conn,
                self.aid,
                final,
                reason=reason,
                actor="runner",
                expected_epoch=self.epoch,
                expected_from=[A.RUNNING, A.PREPARING] if final == A.FAILED else [A.RUNNING],
                extra_updates={"cleanup_status": "verified"},
            )
            conn.execute(
                "INSERT OR REPLACE INTO assessment_outcomes(assessment_id, run_epoch, final_state, security_verdict,"
                " results_sha256, limitations_json, statistics_json, created_at) VALUES (?,?,?,?,?,?,?,?)",
                (
                    self.aid,
                    self.epoch,
                    final.value,
                    "NOT_ASSESSED",
                    results_sha256(conn, self.aid),
                    repo.dumps(limitations),
                    repo.dumps(stats),
                    now_iso(),
                ),
            )
            repo.write_checkpoint(conn, self.aid, self.epoch, f"final: {final.value}")
        return EXIT_OK

    def _finish_interrupted(self, reason: str) -> int:
        conn = self.db()
        with write_tx(conn):
            row = repo.get_assessment(conn, self.aid)
            if int(row["run_epoch"]) != self.epoch:
                return EXIT_OK  # superseded; nothing to record
            conn.execute(
                "UPDATE work_units SET state='INTERRUPTED' WHERE assessment_id=? AND state IN ('RUNNING','CANCELLED')",
                (self.aid,),
            )
            if A(row["state"]) in (A.PREPARING, A.RUNNING, A.WAITING_FOR_DEPENDENCY, A.WAITING_FOR_APPROVAL):
                repo.transition_assessment(
                    conn, self.aid, A.INTERRUPTED, reason=reason, actor="runner", expected_epoch=self.epoch
                )
            repo.write_checkpoint(conn, self.aid, self.epoch, "interrupted")
        return EXIT_OK

    def finish_stop(self) -> int:
        """STOP_REQUESTED → STOPPING → (verified cleanup) → STOPPED."""
        conn = self.db()
        with write_tx(conn):
            row = repo.get_assessment(conn, self.aid)
            if A(row["state"]) == A.STOP_REQUESTED:
                repo.transition_assessment(
                    conn,
                    self.aid,
                    A.STOPPING,
                    reason="runner acknowledged stop",
                    actor="runner",
                    expected_epoch=self.epoch,
                    extra_updates={"cleanup_status": "pending"},
                )
            conn.execute(
                "UPDATE work_units SET state='CANCELLED' WHERE assessment_id=? AND state='RUNNING'", (self.aid,)
            )
        remaining = terminate_owned_processes(conn, self.aid, term_grace=self.cfg.supervision.term_grace_seconds)
        with write_tx(conn):
            if remaining:
                conn.execute(
                    "UPDATE assessments SET cleanup_status='unverified', updated_at=? WHERE id=?", (now_iso(), self.aid)
                )
                repo.append_event(
                    conn,
                    self.aid,
                    "cleanup",
                    {
                        "cleanup": "unverified",
                        "remaining_processes": remaining,
                        "message": "some owned processes could not be confirmed terminated; "
                        "assessment remains STOPPING",
                    },
                    level="error",
                )
                return EXIT_STOP_UNVERIFIED
            repo.write_checkpoint(conn, self.aid, self.epoch, "stopped")
            repo.transition_assessment(
                conn,
                self.aid,
                A.STOPPED,
                reason="stopped; owned processes verified gone",
                actor="runner",
                expected_epoch=self.epoch,
                expected_from=[A.STOPPING],
                extra_updates={"cleanup_status": "verified"},
            )
        return EXIT_OK

    def _cleanup_tmp(self) -> None:
        if self.tmpdir is None:
            return
        try:
            remove_owned_tree(self.tmpdir, allowed_parent=self.adir / "tmp")
        except (OSError, UnsafePath) as exc:
            log.warning("temporary directory cleanup failed: %s", exc)


class UnitHost:
    """WorkHost implementation: supervised subprocesses, guarded events and evidence storage."""

    def __init__(self, runner: Runner, unit_id: str, phase_key: str, unit_key: str, adapter: str, fault: str | None):
        self.runner = runner
        self.unit_id = unit_id
        self.phase_key = phase_key
        self.unit_key = unit_key
        self.adapter = adapter
        self.fault = fault
        self.cancel = runner.cancel

    def emit(self, type_: str, payload: dict[str, Any], *, level: str = "info") -> None:
        conn = self.runner.db()
        if type_ == "model_usage":
            # LC-08: usage is recorded only while the assessment still accepts work.
            with write_tx(conn):
                row = repo.get_assessment(conn, self.runner.aid)
                if row["state"] in {s.value for s in NO_DISPATCH_STATES} or int(row["run_epoch"]) != self.runner.epoch:
                    raise AdapterError(AdapterErrorClass.CANCELLED, "assessment no longer accepts work")
                repo.append_event(
                    conn,
                    self.runner.aid,
                    type_,
                    {**payload, "unit": self.unit_key, "phase": self.phase_key},
                    level=level,
                )
            return
        repo.append_event(
            conn, self.runner.aid, type_, {**payload, "unit": self.unit_key, "phase": self.phase_key}, level=level
        )

    def store_evidence(self, name: str, data: bytes, *, kind: str, sensitivity: str, simulated: bool) -> EvidenceRef:
        sha = hashlib.sha256(data).hexdigest()
        ext = os.path.splitext(name)[1][:10] or ".bin"
        rel = f"evidence/{sha[:2]}/{sha}{ext}"
        adir = self.runner.adir
        try:
            existing = read_contained(adir, rel, max_bytes=len(data) + 1)
            if hashlib.sha256(existing).hexdigest() != sha:
                raise IntegrityViolation("content-addressed evidence file does not match its hash")
        except FileNotFoundError:
            assert self.runner.quota is not None  # noqa: S101
            self.runner.quota.charge(len(data))
            write_contained(adir, rel, data)  # written and fsynced before the referencing transaction
        eid = repo.new_id("evd")
        conn = self.runner.db()
        with write_tx(conn):
            conn.execute(
                "INSERT INTO evidence(id, assessment_id, work_unit_id, kind, relpath, sha256, size_bytes, sensitivity,"
                " simulated, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (eid, self.runner.aid, self.unit_id, kind, rel, sha, len(data), sensitivity, int(simulated), now_iso()),
            )
        return EvidenceRef(eid, sha, rel, len(data))

    # -------------------------------------------------------------- supervised subprocess
    def run_process(self, argv: list[str], *, timeout_s: float) -> ProcessOutcome:
        r = self.runner
        conn = r.db()
        worker_id = repo.new_id("wrk")
        with write_tx(conn):
            row = repo.get_assessment(conn, r.aid)
            if row["state"] in {s.value for s in NO_DISPATCH_STATES} or int(row["run_epoch"]) != r.epoch:
                raise AdapterError(AdapterErrorClass.CANCELLED, "assessment no longer accepts work")
            conn.execute(
                "INSERT INTO workers(id, assessment_id, runner_id, work_unit_id, adapter, state, started_at)"
                " VALUES (?,?,?,?,?,'STARTING',?)",
                (worker_id, r.aid, r.runner_id, self.unit_id, self.adapter, now_iso()),
            )
            repo.append_event(
                conn,
                r.aid,
                "worker_start",
                {"worker_id": worker_id, "adapter": self.adapter, "phase": self.phase_key, "unit": self.unit_key},
                worker_id=worker_id,
            )
        assert r.tmpdir is not None  # noqa: S101
        started = time.monotonic()
        proc = spawn_worker(argv, cwd=r.tmpdir, env=minimal_env(r.layout, tmpdir=r.tmpdir))
        ident = identity.capture(proc.pid)
        with write_tx(conn):
            if ident is not None:
                r._record_process(conn, ident, kind="worker", worker_id=worker_id, argv=argv)
            conn.execute(
                "UPDATE workers SET state=?, heartbeat_at=? WHERE id=?",
                ("ACTIVE" if ident is not None else "STARTING", now_iso(), worker_id),
            )
        assert proc.stdout is not None  # noqa: S101
        reader = BoundedReader(proc.stdout, r.cfg.storage.max_worker_output_bytes)
        reader.start()
        records: list[dict[str, Any]] = []
        termination: str | None = None
        known_desc: dict[int, ProcessIdentity] = {}
        last_hb = last_scan = 0.0
        how = "exited"
        try:
            while True:
                if proc.poll() is not None:
                    break
                now = time.monotonic()
                for line in reader.drain_lines():
                    rec = _parse_record(line)
                    if rec is None:
                        continue
                    records.append(rec)
                    if rec.get("type") == "progress":
                        self._progress(worker_id, rec)
                        if self.fault == "crash_runner_during" and r.epoch == 1:
                            log.warning("fault injection: runner SIGKILL during worker")
                            os.kill(os.getpid(), signal.SIGKILL)
                if now - last_scan >= 0.2 and ident is not None:
                    last_scan = now
                    self._scan_descendants(proc.pid, ident, worker_id, known_desc)
                if now - last_hb >= 1.0:
                    last_hb = now
                    with write_tx(conn):
                        conn.execute("UPDATE workers SET heartbeat_at=? WHERE id=?", (now_iso(), worker_id))
                if now - started > timeout_s:
                    termination = "timeout"
                    how = self._terminate(proc, ident, grace=0.0)
                    break
                r.poll_control()
                if r.cancel.cancelled:
                    termination = "cancelled"
                    how = self._terminate(proc, ident, grace=r.grace_seconds())
                    break
                time.sleep(0.05)
        finally:
            try:
                proc.wait(timeout=30)
            except Exception:  # noqa: BLE001
                log.error("worker %s did not exit after termination", worker_id)
            reader.join(timeout=5)
            if not reader.is_alive():
                proc.stdout.close()
            leftovers = self._reap_descendants(ident, known_desc)
        for line in reader.drain_lines():
            rec = _parse_record(line)
            if rec is not None:
                records.append(rec)
        stats = reader.stats()
        rc = proc.returncode
        if termination == "timeout":
            wstate = WorkerState.TIMED_OUT
        elif how == "killed" or rc == -signal.SIGKILL:
            wstate = WorkerState.KILLED
        elif termination == "cancelled" or (rc is not None and rc < 0):
            wstate = WorkerState.TERMINATED
        elif rc == 0:
            wstate = WorkerState.EXITED_OK
        else:
            wstate = WorkerState.EXITED_ERROR
        with write_tx(conn):
            conn.execute(
                "UPDATE workers SET state=?, ended_at=?, exit_code=?, output_bytes=?, output_truncated=?, termination=?"
                " WHERE id=?",
                (
                    wstate.value,
                    now_iso(),
                    rc,
                    stats["total_bytes"],
                    int(stats["truncated"]),
                    termination or how,
                    worker_id,
                ),
            )
            conn.execute(
                "UPDATE owned_processes SET state=?, ended_at=? WHERE worker_id=? AND kind='worker'",
                ("killed" if wstate == WorkerState.KILLED else "exited", now_iso(), worker_id),
            )
            for pid in known_desc:
                conn.execute(
                    "UPDATE owned_processes SET state=?, ended_at=? WHERE worker_id=? AND kind='descendant' AND pid=?",
                    ("unverified" if pid in leftovers else "exited", now_iso(), worker_id, pid),
                )
            repo.append_event(
                conn,
                r.aid,
                "worker_exit",
                {
                    "worker_id": worker_id,
                    "state": wstate.value,
                    "exit_code": rc,
                    "termination": termination or how,
                    "output_bytes": stats["total_bytes"],
                    "output_truncated": stats["truncated"],
                    "unverified_descendants": len(leftovers),
                },
                level="warning" if wstate not in (WorkerState.EXITED_OK,) else "info",
                worker_id=worker_id,
            )
        return ProcessOutcome(
            exit_code=rc,
            records=records,
            output_bytes=stats["total_bytes"],
            truncated=bool(stats["truncated"]),
            termination=termination,  # type: ignore[arg-type]
            duration_s=time.monotonic() - started,
            worker_id=worker_id,
        )

    def _progress(self, worker_id: str, rec: dict[str, Any]) -> None:
        conn = self.runner.db()
        now = now_iso()
        with write_tx(conn):
            conn.execute("UPDATE workers SET last_progress_at=?, heartbeat_at=? WHERE id=?", (now, now, worker_id))
            conn.execute("UPDATE assessments SET last_progress_at=? WHERE id=?", (now, self.runner.aid))
            repo.append_event(
                conn,
                self.runner.aid,
                "progress",
                {"phase": self.phase_key, "unit": self.unit_key, "step": rec.get("step"), "of": rec.get("of")},
                level="debug",
                worker_id=worker_id,
            )

    def _scan_descendants(
        self, root_pid: int, worker: ProcessIdentity, worker_id: str, known: dict[int, ProcessIdentity]
    ) -> None:
        table = procinfo.process_table()
        for d in procinfo.descendants(root_pid, table):
            if d.zombie:
                continue
            prev = known.get(d.pid)
            if prev is not None:
                # A known descendant may leave the worker's process group after it was first seen (setsid after
                # the scan): record its new group/session so it is still signalled, and warn once. The start
                # time must match, so a reused PID is never mistaken for the same process.
                if prev.start_time == d.start_time and d.pgid not in (prev.pgid, worker.pgid):
                    moved = ProcessIdentity(
                        pid=d.pid,
                        pgid=d.pgid,
                        sid=d.sid,
                        start_time=d.start_time,
                        exe=None,
                        boot_id=worker.boot_id,
                        uid=d.uid,
                    )
                    known[d.pid] = moved
                    conn = self.runner.db()
                    with write_tx(conn):
                        self.runner._record_process(
                            conn, moved, kind="descendant", worker_id=worker_id, note="escaped worker process group"
                        )
                        repo.append_event(
                            conn,
                            self.runner.aid,
                            "supervision",
                            {
                                "warning": "descendant left the worker process group",
                                "pid": d.pid,
                                "worker_id": worker_id,
                            },
                            level="warning",
                            worker_id=worker_id,
                        )
                continue
            ident = ProcessIdentity(
                pid=d.pid, pgid=d.pgid, sid=d.sid, start_time=d.start_time, exe=None, boot_id=worker.boot_id, uid=d.uid
            )
            known[d.pid] = ident
            escaped = d.pgid != worker.pgid
            conn = self.runner.db()
            with write_tx(conn):
                self.runner._record_process(
                    conn,
                    ident,
                    kind="descendant",
                    worker_id=worker_id,
                    note="escaped worker process group" if escaped else None,
                )
                if escaped:
                    repo.append_event(
                        conn,
                        self.runner.aid,
                        "supervision",
                        {"warning": "descendant left the worker process group", "pid": d.pid, "worker_id": worker_id},
                        level="warning",
                        worker_id=worker_id,
                    )

    def _terminate(self, proc: Any, ident: ProcessIdentity | None, *, grace: float) -> str:
        """SIGINT (cooperative) → grace → SIGTERM → term grace → SIGKILL, owned group only."""
        r = self.runner
        if ident is None:
            return "exited"
        steps: list[tuple[signal.Signals, float]] = []
        if grace > 0:
            steps.append((signal.SIGINT, grace))
        steps.append((signal.SIGTERM, r.cfg.supervision.term_grace_seconds))
        steps.append((signal.SIGKILL, 5.0))
        for sig, wait_s in steps:
            res = identity.signal_group(ident, sig)
            r.event(
                "supervision",
                {
                    "action": "signal",
                    "signal": sig.name,
                    "pgid": ident.pgid,
                    "sent": res.sent,
                    "verdict": res.validation.verdict.value,
                },
                level="debug",
            )
            deadline = time.monotonic() + wait_s
            while time.monotonic() < deadline:
                if proc.poll() is not None and not identity.is_alive(ident):
                    return (
                        "killed" if sig == signal.SIGKILL else ("terminated" if sig == signal.SIGTERM else "cancelled")
                    )
                time.sleep(0.05)
        return "killed"

    def _reap_descendants(self, worker: ProcessIdentity | None, known: dict[int, ProcessIdentity]) -> list[int]:
        """After the worker ends, terminate any recorded descendant still alive (validated)."""
        leftovers: list[int] = []
        if worker is not None and identity.is_alive(worker):
            for sig in (signal.SIGTERM, signal.SIGKILL):
                identity.signal_group(worker, sig)
                time.sleep(0.2)
        for pid, ident in known.items():
            if not identity.process_alive(ident):
                continue
            self.runner.event("supervision", {"action": "terminate_descendant", "pid": pid}, level="warning")
            for sig in (signal.SIGTERM, signal.SIGKILL):
                identity.signal_process(ident, sig)
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and identity.process_alive(ident):
                    time.sleep(0.05)
                if not identity.process_alive(ident):
                    break
            if identity.process_alive(ident):
                leftovers.append(pid)
        return leftovers


def _parse_record(line: bytes) -> dict[str, Any] | None:
    try:
        rec = json.loads(line)
    except (ValueError, UnicodeDecodeError):
        return None
    return rec if isinstance(rec, dict) else None


def results_sha256(conn: sqlite3.Connection, assessment_id: str) -> str:
    h = hashlib.sha256()
    for r in conn.execute(
        "SELECT phase_key, unit_key, result_sha256 FROM work_units WHERE assessment_id=? AND state='SUCCEEDED'"
        " ORDER BY phase_key, unit_key",
        (assessment_id,),
    ):
        if r["phase_key"] == "preflight":
            continue
        h.update(f"{r['phase_key']}/{r['unit_key']}={r['result_sha256']}\n".encode())
    return h.hexdigest()


def statistics(conn: sqlite3.Connection, assessment_id: str) -> dict[str, Any]:
    phases: dict[str, int] = {}
    for r in conn.execute(
        "SELECT state, count(*) n FROM phase_executions WHERE assessment_id=? GROUP BY state", (assessment_id,)
    ):
        phases[r["state"]] = int(r["n"])
    workers: dict[str, int] = {}
    for r in conn.execute(
        "SELECT state, count(*) n FROM workers WHERE assessment_id=? GROUP BY state", (assessment_id,)
    ):
        workers[r["state"]] = int(r["n"])
    ev = conn.execute(
        "SELECT count(*) n, coalesce(sum(size_bytes),0) b FROM evidence WHERE assessment_id=?", (assessment_id,)
    ).fetchone()
    mu = conn.execute(
        "SELECT count(*) FROM events WHERE assessment_id=? AND type='model_usage'", (assessment_id,)
    ).fetchone()[0]
    retries = conn.execute(
        "SELECT coalesce(sum(max(attempts-1,0)),0) FROM work_units WHERE assessment_id=?", (assessment_id,)
    ).fetchone()[0]
    return {
        "work_units": repo.unit_counts(conn, assessment_id),
        "phase_executions": phases,
        "workers": workers,
        "evidence_items": int(ev["n"]),
        "evidence_bytes": int(ev["b"]),
        "simulated_model_turns": int(mu),
        "retries": int(retries),
        "events": int(
            conn.execute("SELECT count(*) FROM events WHERE assessment_id=?", (assessment_id,)).fetchone()[0]
        ),
    }


def _alive(ident: ProcessIdentity, group: bool) -> bool:
    return identity.is_alive(ident) if group else identity.process_alive(ident)


def _terminate_one(
    conn: sqlite3.Connection, assessment_id: str, ident: ProcessIdentity, *, group: bool, term_grace: float
) -> str:
    """SIGTERM → wait → SIGKILL for one owned group/process; returns the outcome."""
    if not _alive(ident, group):
        return "exited"
    for sig, wait_s in ((signal.SIGTERM, term_grace), (signal.SIGKILL, 5.0)):
        res = identity.signal_group(ident, sig) if group else identity.signal_process(ident, sig)
        repo.append_event(
            conn,
            assessment_id,
            "supervision",
            {
                "action": "terminate_orphan" if group else "terminate_descendant",
                "pid": ident.pid,
                "pgid": ident.pgid,
                "signal": sig.name,
                "sent": res.sent,
                "verdict": res.validation.verdict.value,
            },
            level="warning",
        )
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            if not _alive(ident, group):
                return "killed" if sig == signal.SIGKILL else "terminated"
            time.sleep(0.05)
    v = identity.validate_group(ident) if group else identity.validate_process(ident)
    return "unverified" if v.signalable else "exited"


def terminate_owned_processes(conn: sqlite3.Connection, assessment_id: str, *, term_grace: float) -> list[int]:
    """Terminate every live owned worker/descendant of an assessment (identity-validated).

    Returns the PIDs that could not be confirmed gone. Shared by the runner (stop) and the
    controller (reconciliation of orphans, force stop).
    """
    rows = conn.execute(
        "SELECT * FROM owned_processes WHERE assessment_id=? AND state IN ('live','unverified') AND kind != 'runner'",
        (assessment_id,),
    ).fetchall()
    remaining: list[int] = []
    for row in rows:
        ident = identity.from_row(row)
        if ident is None:
            continue
        outcome = _terminate_one(conn, assessment_id, ident, group=row["kind"] == "worker", term_grace=term_grace)
        if outcome == "unverified":
            remaining.append(ident.pid)
        with repo.tx(conn):
            conn.execute(
                "UPDATE owned_processes SET state=?, ended_at=? WHERE id=?",
                (outcome, now_iso() if outcome != "unverified" else None, row["id"]),
            )
    return remaining


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="safe-runner")
    ap.add_argument("--assessment", required=True)
    ap.add_argument("--epoch", type=int, required=True)
    args = ap.parse_args(argv)
    set_private_umask()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    state_dir = resolve_state_dir()
    from safe_framework.config import load_config

    cfg = load_config(state_dir / "config.yaml")
    layout = Layout(state_dir, resolve_evidence_dir(configured=cfg.storage.evidence_dir))
    runner = Runner(layout, args.assessment, args.epoch)
    try:
        return runner.run()
    except Exception:  # noqa: BLE001 - last-resort recording of the failure
        log.error("runner failed: %s", redact_text(traceback.format_exc()))
        try:
            runner._finish_interrupted("runner internal error (see runner log)")
        except Exception:
            log.exception("could not record interruption")
        return 1


if __name__ == "__main__":
    sys.exit(main())
