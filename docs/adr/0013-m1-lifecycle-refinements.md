# ADR-0013: Lifecycle refinements found during M1 implementation

- **Status:** Accepted (M1)
- **Date:** 2026-12-01

## Context

Implementing the M0 lifecycle exposed cases the diagram did not cover.

## Decision

1. **`QUEUED → FAILED`** when the runner cannot be spawned, and **`QUEUED → INTERRUPTED`** when the
   spawned runner disappears before claiming the assessment. Without them a spawn failure would
   leave an assessment stuck in QUEUED.
2. **Phase state `INTERRUPTED`**: a phase execution ended by runner loss (crash, kill, reboot) is
   recorded as INTERRUPTED, distinct from CANCELLED (stop) and FAILED.
3. **Run epochs (fencing tokens).** Every start/resume increments `assessments.run_epoch`; the
   runner carries its epoch and every state change or work-unit commit checks it inside the same
   transaction. A stale or duplicate runner can neither claim the assessment nor commit work.
4. **Executable path is audit-only** in identity validation. macOS framework Python re-executes
   itself into `Python.app`, so the path changes legitimately after `exec`; `exec` never changes the
   kernel start time, which is what distinguishes a reused PID. Identity = boot session + PID +
   start time + process group + session + UID.
5. **Unverified cleanup keeps the assessment in `STOPPING`** with `cleanup_status = unverified`
   instead of reporting STOPPED; reconciliation completes the stop once no owned process remains.
6. **Explicit simulation.** M1 has no real scanners or models, so `safe assess` refuses to run
   without `--simulate`; simulated phases are labelled in every status, event and outcome; the
   security verdict is always `NOT_ASSESSED`; such runs end `COMPLETED_WITH_LIMITATIONS`.
7. **Preflight re-runs on every resume** (disk, target identity, manifest validity); completed
   work units are never re-run unless the snapshot fails verification and the owner passes
   `--revalidate`.

## Consequences

Transition table and tests updated (27 allowed of 169 pairs). Lifecycle documentation updated.
