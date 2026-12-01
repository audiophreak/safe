# M1 implementation — core assessment engine

Status: implemented and locally validated on 2026-12-01 (macOS 27, Apple silicon, Python 3.14.10).
Awaiting owner review at the M1 acceptance gate. Remote CI has **not** run (no push authorized).

## 1. What M1 is — and is not

M1 delivers the engine every later milestone builds on: configuration, persistent state, the
assessment state machine, supervised runner/worker processes, checkpoints and resume, the local API
with its security gateway, the event stream, resource safeguards and typed adapter contracts.

M1 does **not** assess security. There are no scanners (M3), no AI providers (M4), no standards
catalogs (M2) and no dynamic testing (M5). Analysis phases are **simulated** by deterministic
synthetic workers so the engine can be exercised end to end; this is enforced (`--simulate` is
mandatory) and disclosed everywhere (status, events, outcome `security_verdict = NOT_ASSESSED`).

## 2. Package layout (`src/safe_framework/`)

| Module | Responsibility |
|---|---|
| `config.py` | Pydantic configuration (`extra="forbid"`), loopback-only bind, billing invariants |
| `paths.py`, `fsutil.py` | Private layout; 0700/0600 creation; fd-relative `O_NOFOLLOW` access; containment |
| `redaction.py` | Secret/token/home-path redaction for events, logs, errors and CLI output |
| `store/db.py`, `store/migrations.py`, `store/repo.py` | SQLite (WAL, `synchronous=FULL`), transactional migrations with backup, the single transition function, event log, checkpoints |
| `engine/states.py` | 13 assessment states and the transition table; phase, work-unit and worker states |
| `engine/planner.py` | 15 phases × depth with explicit M1 availability |
| `engine/snapshot.py` | Immutable snapshots from Git objects; verification |
| `engine/runner.py` | Runner process: claim, phases, bounded worker pool, checkpoints, stop, outcome |
| `engine/controller.py` | Create/start/stop/resume/reconcile/status — shared by CLI and API |
| `supervision/procinfo.py` | Process table (macOS libproc via ctypes, Linux procfs), boot session id |
| `supervision/identity.py` | Identity validation and the **only** signalling functions |
| `supervision/spawn.py` | Runner/worker spawning (sessions, process groups, env allowlist), bounded output |
| `policy/targets.py`, `policy/manifest.py`, `policy/resources.py`, `policy/billing.py` | Target registry, authorization manifests, disk/quota safeguards, billing rules |
| `adapters/base.py`, `adapters/fake.py`, `adapters/synthetic_worker.py` | Adapter contracts; simulated scanner/model/runtime adapters |
| `service/security.py`, `service/app.py`, `service/server.py`, `service/static/` | Gateway, routes, SSE, server lifecycle, temporary monitoring page |
| `cli/main.py`, `cli/doctor.py`, `cli/selftest.py` | Typer CLI, environment discovery, self-test |

## 3. Persistent state

SQLite schema v1 (`store/migrations.py`): `targets`, `assessments` (state, reason, run epoch, stop
mode, snapshot commit/hash, manifest hash, cleanup status), `assessment_configs` (configuration
snapshot + hash), `state_transitions` (audit history), `phase_executions` (attempt chain),
`work_units`, `runners`, `workers`, `owned_processes` (identity of every process SAFE started),
`events` (append-only, monotonic `seq`), `checkpoints`, `authorization_manifests`, `evidence`
(content-addressed, hashed, sensitivity, simulated flag), `assessment_outcomes`, `sessions`,
`launch_tokens`, `schema_migrations`.

- Every related change runs in one `BEGIN IMMEDIATE` transaction (busy timeout 10 s + jittered retry).
- Evidence files are written and fsynced **before** the transaction that references them.
- A work unit's success, the assessment's last-progress time, its event and a checkpoint commit
  atomically — the durable checkpoint.
- Migrations are transactional, idempotent, checksum-verified, refuse newer schemas and back up a
  populated database first. `PRAGMA quick_check` runs whenever the engine opens.

## 4. Lifecycle and recovery

See [assessment-lifecycle.md](assessment-lifecycle.md) and ADR-0013. Key properties, each tested:

- Create is idempotent (unique idempotency key; key reuse with different parameters → conflict).
- Start is idempotent: only the caller winning `CREATED → QUEUED` spawns a runner; the runner
  refuses to claim if another live runner exists or its epoch is stale.
- Stop prevents further dispatch: worker starts and model-usage events are written only inside a
  transaction that re-checks the assessment state, so none can follow `STOP_REQUESTED`.
- Interrupted ≠ completed: units in flight at a crash become `INTERRUPTED` (or `CANCELLED` on stop)
  and are re-run on resume; `SUCCEEDED` units are never re-run (unless the snapshot fails
  verification and the owner passes `--revalidate`).
- Failed work is never reported as verified: failed/timed-out units have no result hash; a failed
  required phase fails the assessment; resume of FAILED needs `--retry-failed`.
- Resume re-verifies the target identity, every snapshot file and the authorization manifest, and
  uses the assessment's recorded configuration snapshot.
- Reconciliation (service start, every 15 s, and before `status`/`stop`/`resume`) turns a vanished
  runner into `INTERRUPTED` (or completes a pending stop), terminating orphaned workers first.

## 5. Process supervision

- Runner: `start_new_session=True` (own session and group); survives service restarts and terminal
  hang-ups. Workers: `process_group=0` (own group inside the runner's session).
- `owned_processes` records boot session, PID, PGID, SID, UID, kernel start time, executable (audit)
  and argv hash for runners, workers and every descendant observed.
- Before any signal: boot session unchanged, UID ours, leader start time and PGID/SID unchanged —
  else no signal (PID reuse, AC-M1-04). Leaderless groups are signalled only if every member is in
  the recorded session and younger than the leader. PGID ≤ 1, our own group and our own PID are
  never signalled. No signalling by name exists (AST test).
- Descendants that leave their worker's group (e.g. `setsid`) are detected by ancestry scans every
  200 ms, recorded and terminated individually after identity validation.
- Stop: SIGINT → grace (5–300 s, default 30) → SIGTERM → `term_grace_seconds` (10) → SIGKILL, then
  verification; force stop skips to SIGKILL. Cleanup that cannot be verified is reported, not hidden.
- Heartbeats: runner every `heartbeat_interval_seconds` (2 s) in the DB, heartbeat events every
  30 s; workers every second while their identity validates. Progress (`last_progress_at`) only
  advances on real progress records or committed work — process existence is not progress.

## 6. Where each safeguard is enforced

| Safeguard | Enforced by SAFE (code) | Depends on the OS | Future milestone |
|---|---|---|---|
| Loopback-only bind | config validation + bind address | kernel loopback isolation | — |
| Host/Origin/CSRF/session/CORS/size/rate limits | gateway middleware | — | console use in M6 |
| Session cookie confinement | `HttpOnly`, `SameSite=Strict` | browser cookie policy | — |
| Same-user isolation | — (out of scope) | macOS user accounts, file modes | possible XPC/peer-UID transport later |
| Private state/evidence | 0700/0600 creation, ownership checks, `O_NOFOLLOW` | POSIX permissions | encryption at rest (not planned for v1) |
| Path containment / symlink escapes | fd-relative component walk with `O_NOFOLLOW`, hard-link check, registered targets only, device/inode re-verification | `openat`/`O_NOFOLLOW` semantics | — |
| Signals only to owned processes | identity validation in `supervision/identity.py` | PID/PGID semantics, `proc_pidinfo` accuracy | — |
| Descendant termination | ancestry scans + recorded identities | process table visibility | sandboxed worker profiles (M3/M5) |
| No dispatch after stop | transactional state check before worker start / model usage | — | provider-side cancellation (M4, LC-12) |
| Disk safeguards | preflight, reserve pause, per-assessment quota, bounded worker output, size-capped snapshots | filesystem free-space reporting | CPU/memory watchdogs (RES-01, M3) |
| Paid model usage | fail-closed billing policy, schema invariants | — | provider usage observation (M4) |
| Target code never executed | snapshot from Git objects, hardened git env | git behaviour | sandboxed builds for dynamic tests (M5) |

## 7. Validation

Local validation commands are in [development.md](development.md). Results, counts and coverage
are recorded in `PROJECT-STATUS.md` and the M1 acceptance report. Mapping to acceptance criteria:
[acceptance-criteria.md](acceptance-criteria.md) §M1. Limitations: [known-limitations.md](known-limitations.md).
