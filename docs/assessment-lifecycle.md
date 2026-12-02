# Assessment lifecycle

Status: implemented and tested in M1 (2026-12-01). M1 refinements are recorded in ADR-0013.

## 1. Assessment states

```mermaid
stateDiagram-v2
    [*] --> CREATED
    CREATED --> QUEUED: start (idempotency key)
    QUEUED --> PREPARING: runner spawned
    QUEUED --> FAILED: runner could not be spawned (M1)
    QUEUED --> INTERRUPTED: runner vanished before claiming (M1)
    PREPARING --> RUNNING: snapshot + plan ready
    PREPARING --> FAILED: snapshot/plan error
    RUNNING --> WAITING_FOR_APPROVAL: action/model/permission needs owner
    WAITING_FOR_APPROVAL --> RUNNING: approved / alternative chosen
    RUNNING --> WAITING_FOR_DEPENDENCY: provider limit, target down, lock busy
    WAITING_FOR_DEPENDENCY --> RUNNING: dependency available
    RUNNING --> COMPLETED: all required phases succeeded
    RUNNING --> COMPLETED_WITH_LIMITATIONS: finished with gaps (tool missing, phase skipped)
    RUNNING --> FAILED: required phase failed beyond retries
    QUEUED --> STOP_REQUESTED: stop
    PREPARING --> STOP_REQUESTED: stop
    RUNNING --> STOP_REQUESTED: stop
    WAITING_FOR_APPROVAL --> STOP_REQUESTED: stop
    WAITING_FOR_DEPENDENCY --> STOP_REQUESTED: stop
    STOP_REQUESTED --> STOPPING: runner acknowledged
    STOPPING --> STOPPED: workers ended within grace / force stop
    PREPARING --> INTERRUPTED: runner vanished (reconciliation)
    RUNNING --> INTERRUPTED: runner vanished / host sleep-kill / crash
    WAITING_FOR_APPROVAL --> INTERRUPTED: runner vanished
    WAITING_FOR_DEPENDENCY --> INTERRUPTED: runner vanished
    STOPPING --> STOPPED: reconciliation finds no owned processes
    STOPPED --> QUEUED: resume
    INTERRUPTED --> QUEUED: resume
    FAILED --> QUEUED: resume / retry failed phase
    COMPLETED --> [*]
    COMPLETED_WITH_LIMITATIONS --> [*]
```

Each start and resume increments the assessment's **run epoch**; the runner carries it and every
state change or commit it makes is fenced by it (stale or duplicate runners cannot write).
A stop whose cleanup cannot be verified stays in `STOPPING` (`cleanup_status = unverified`).

Terminal states: `COMPLETED`, `COMPLETED_WITH_LIMITATIONS`. Resumable states: `STOPPED`,
`INTERRUPTED`, `FAILED`. Any transition not in this diagram is rejected by the store
(transition table enforced in one function, tested exhaustively).

## 2. Phase and worker states

Phase execution states: `PENDING → READY → RUNNING → (SUCCEEDED | SUCCEEDED_WITH_GAPS | FAILED |
SKIPPED | CANCELLED | INTERRUPTED)`, plus `BLOCKED_APPROVAL`, `BLOCKED_DEPENDENCY`. `INTERRUPTED`
(M1) marks an execution ended by runner loss. Each attempt has its own
**phase execution ID**; retries create new executions referencing the previous one.

Worker states: `STARTING → ACTIVE → (EXITED_OK | EXITED_ERROR | TIMED_OUT | TERMINATED | KILLED |
LOST)`. A worker is `ACTIVE` only while its identity validates and heartbeats arrive.

## 3. Phases by depth

| # | Phase | Quick | Standard | Deep | Required? |
|---|---|---|---|---|---|
| 1 | Preflight (tools, models, budgets, disk, authorization) | ✓ | ✓ | ✓ | yes |
| 2 | Snapshot & inventory | ✓ | ✓ | ✓ | yes |
| 3 | Architecture discovery | – | ✓ | ✓ | yes (Std/Deep) |
| 4 | Secrets | ✓ | ✓ | ✓ | yes |
| 5 | Dependencies (SCA) + SBOM | SCA | ✓ | ✓ | yes |
| 6 | SAST (targeted / full) | targeted | ✓ | ✓ | yes |
| 7 | Configuration review (profile checks) | basic | ✓ | ✓ | yes |
| 8 | Threat modeling (AI) | – | ✓ | ✓ (high-reasoning) | Std/Deep |
| 9 | AI white-box review | – | targeted | full, cross-component | Std/Deep |
| 10 | Requirement-level verification (ASVS etc.) | – | targeted | comprehensive | Deep |
| 11 | Dynamic testing (authorized only) | – | selected | AI-directed | only if authorized; otherwise NOT TESTED |
| 12 | Attack-chain analysis | – | – | ✓ | Deep |
| 13 | Independent challenge pass | – | – | ✓ | Deep |
| 14 | Evidence validation & dedupe | ✓ | ✓ | ✓ | yes |
| 15 | Gate evaluation & reporting | summary | ✓ | formal | yes |

## 4. Checkpoints and idempotency

- `POST /api/v1/assessments` and `safe assess` accept an idempotency key (default: hash of
  target ID + commit + config hash + minute bucket, or explicit `--idempotency-key`). Duplicate
  requests return the existing assessment.
- A **checkpoint** is committed after every work unit: work-unit status, produced evidence IDs,
  findings, model session IDs and ledger revision, in one SQLite transaction. Evidence files are
  written and fsynced *before* the transaction that references them (no dangling references;
  orphaned files are garbage-collected by hash).
- Resume re-plans from the last checkpoint: completed work units are skipped; in-flight units are
  re-run (all work units are designed to be re-runnable because they write to unit-scoped outputs).

## 5. Event log

Append-only `events` table (and JSONL mirror in the evidence directory): monotonically increasing
`seq`, `assessment_id`, `phase_execution_id`, `worker_id`, `type` (`state`, `progress`,
`heartbeat`, `log`, `finding`, `approval`, `warning`, `error`, `resource`, `model_usage`), UTC
timestamp, monotonic time, redacted payload. SSE clients resume with `Last-Event-ID`.

## 6. Retry and failure propagation

- Retries per work unit with exponential backoff for transient classes (timeout, provider 429/5xx,
  target connection refused during startup); no retry for policy denials or validation errors.
- A failed **required** phase → assessment `FAILED` (resumable); a failed **optional** phase →
  `SUCCEEDED_WITH_GAPS` at assessment level → `COMPLETED_WITH_LIMITATIONS`, and the gate cannot be
  unqualified GO if the gap affects critical controls.

## 7. Approvals

Approval requests are records with: requested action, reason, risk, scope, requester (engine
phase), expiry. Approvals are made only by the owner via console or CLI (`safe approve ID` /
`safe reject ID`); model output can never create an approval. Pending approvals survive restarts.

**Amendment 2026-12-01 (ADR-0019, design; implemented in M5):** exploit-validation approvals are
per finding and per exact action (full field list and binding rules in
[targets-and-testing-policies.md](targets-and-testing-policies.md) §5). A pending approval puts only
the dependent work units into `BLOCKED_APPROVAL`; the assessment stays `RUNNING` while other
authorized work remains and enters `WAITING_FOR_APPROVAL` only when every remaining unit is blocked.
Operator decisions: approve, report without validation, deny, stop. "Finish without pending
validations" expires open requests and yields `COMPLETED_WITH_LIMITATIONS`. Testing aggressiveness
(P1–P5) and capability selection are independent of the depth table in §3 (ADR-0018).
