# Assessment lifecycle

An assessment is a durable, resumable state machine. It survives closing the browser, stopping the service and
crashes, and it never reports progress it did not make.

## Depths

| Depth | Static scanners | AI session (`safe ai start`, optional) |
|---|---|---|
| `quick` | Gitleaks (tree and history), OSV-Scanner, Semgrep, ShellCheck, SAFE native checks, Semgrep IaC rules | none |
| `standard` | as quick, plus Syft (SBOM) and Bandit | architecture, threat model and white-box review on the `standard_review` route; independent challenge on the `challenge` route |
| `deep` | as standard | architecture and threat model on `complex_reasoning`, review on `deep_review`, challenge on `challenge` |

`safe plan TARGET --depth …` shows the effective plan before you start, including every discipline that will be
`NOT TESTED` and why (not applicable, not authorized, policy below minimum, not implemented in this build).

## Running

```bash
safe assess example-app --static --depth standard --wait
safe assess example-app --static --catalog owasp-asvs --applicability-profile …   # pin catalogs for coverage
```

- `--static` runs the sandboxed deterministic scanners. AI work runs afterwards as an AI session on the completed
  assessment ([AI providers](ai-providers.md)); dynamic work as a dynamic session ([Dynamic testing](dynamic-testing.md)).
- `--simulate` runs the engine-validation profile: simulated phases, **no security analysis**, verdict
  `NOT_ASSESSED`. It exists to test the engine, not your application.
- `--foreground` runs in the current process (headless use). `--strict` makes "completed with limitations" exit 8.

## States

| State | Meaning |
|---|---|
| `CREATED`, `QUEUED`, `PREPARING` | Accepted, waiting for capacity, taking the snapshot and plan |
| `RUNNING` | Work units are executing |
| `WAITING_FOR_APPROVAL` | An action, model or permission needs your decision |
| `WAITING_FOR_DEPENDENCY` | A dependency is unavailable (provider limit, disk below the reserve, lock busy); work resumes when it returns |
| `STOP_REQUESTED`, `STOPPING`, `STOPPED` | Stopping gracefully, then stopped |
| `INTERRUPTED` | The runner disappeared (crash, sleep, reboot) |
| `FAILED` | A required phase failed beyond its retries |
| `COMPLETED` | Every required phase succeeded |
| `COMPLETED_WITH_LIMITATIONS` | Finished with gaps, each listed (for example a scanner not installed or a phase skipped) |

`STOPPED`, `INTERRUPTED` and `FAILED` are resumable: `safe resume asm_…` continues from the last checkpoint
(`--retry-failed` re-runs failed units). Completed work is never repeated.

## Guarantees

- **Fenced writes.** Each start and resume increments the run epoch. A stale or duplicate runner cannot write.
- **Owned processes only.** Stopping signals only SAFE's own process groups, after identity validation, gracefully
  first (`supervision.grace_seconds`), then forcibly. A stop whose cleanup cannot be verified stays `STOPPING`
  with `cleanup_status: unverified`.
- **Honest progress.** Status shows phases and work units. Stalls are reported (`stall_progress_seconds`), never
  hidden behind a percentage.
- **Faults.** The failure campaign injected 131 faults and stop/resume scenarios with 0 inconsistent states (M8).

Design detail: [`assessment-lifecycle.md`](https://github.com/audiophreak/safe/blob/main/docs/assessment-lifecycle.md).
