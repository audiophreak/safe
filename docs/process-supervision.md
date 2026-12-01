# Process supervision

Status: implemented in M1 with dedicated tests (2026-12-01). Implementation notes in
[m1-implementation.md](m1-implementation.md) §5; M1 refinements in ADR-0013.

## 1. Ownership model

```mermaid
flowchart TB
    SV["safe serve (API)<br/>pid A, pgid A"] -- "spawn (start_new_session)" --> RN["safe-runner &lt;assessment&gt;<br/>pid B, sid B, pgid B"]
    RN --> W1["scanner worker<br/>own pgid C (setpgid)"]
    RN --> W2["claude -p worker<br/>own pgid D"]
    RN --> W3["test build / container controller<br/>own pgid E"]
    W2 --> W2c["claude's children<br/>(inherit pgid D)"]
```

- Every SAFE-spawned process is recorded in `owned_processes`: `pid`, `pgid`, `sid`, process
  start time (macOS: `proc_pidinfo` `pbi_start_tvsec/usec`; Linux: `/proc/<pid>/stat` field 22 +
  boot ID), executable path, argv hash, parent, assessment, worker ID, boot session ID.
- Workers get their own process group so a whole tool tree can be signalled together
  (`os.killpg`), while the runner survives a worker kill.
- Containers started for dynamic testing are tracked by container ID and labels, not PIDs.

## 2. Identity validation before any signal

```text
validate(record):
  boot session unchanged (macOS kern.bootsessionuuid / Linux boot_id)   else → record LOST
  process with record.pid exists                                         else → EXITED
  current start time == record.start_time                                else → PID reused → never signal
  current pgid == record.pgid                                            else → refuse, log
  (executable path is recorded for audit only — exec() keeps the start time; ADR-0013)
signal_group(record, sig):
  validate(record) → os.killpg(record.pgid, sig)
```

Descendants that leave their worker's process group (e.g. via `setsid`) are detected by ancestry
scans (every 200 ms), recorded with their identity and terminated individually after validation;
a descendant that escapes *and* is re-parented between two scans cannot be attributed (documented
limitation; see known-limitations.md).

Never: `pkill`, `killall`, signalling by executable name, signalling PIDs not in
`owned_processes`, signalling process group 0/1, or the service's or user's shell group.
Tests assert these primitives are absent from the codebase.

## 3. Graceful and forced stop

| Step | Action | Bound |
|---|---|---|
| 1 | Set assessment `STOP_REQUESTED`; runner stops scheduling new work units, rejects new model turns, cancels pending approvals | immediate |
| 2 | Runner sends cooperative cancel to workers (close stdin for `claude` stream-json, ZAP API stop, SIGINT to tool group) | — |
| 3 | `STOPPING`: wait for workers to exit | grace 30 s (configurable 5–300 s) |
| 4 | SIGTERM to remaining owned groups | +10 s |
| 5 | SIGKILL to remaining owned groups (force stop also jumps here after confirmation) | — |
| 6 | Cleanup: containers stopped/removed by label, temp DBs dropped, power assertion released | bounded 60 s |
| 7 | Checkpoint flushed; `STOPPED` | — |

After `STOPPED`, the budget ledger and event log prove no further turns or scanner operations
occurred (tested: a stopped assessment emits zero `model_usage` or `worker_start` events).

**Provider-side cancellation:** terminating the `claude` process ends SAFE's consumption, but a
request already in flight may complete server-side and count toward usage. SAFE cannot guarantee
remote cancellation; this is shown in the console and documented (LC-12).

## 4. Heartbeats and stall detection

- Runner writes a heartbeat every 5 s (`runners.heartbeat_at`), workers every 5–15 s (wrapper
  thread for opaque tools; stream events for `claude`).
- Service reconciliation every 15 s: runner heartbeat stale > 60 s **and** identity invalid →
  `INTERRUPTED`; stale but identity valid → `suspected stall` warning (process exists ≠ progress).
- Progress events are distinct from heartbeats (see web-console-design §4).

## 5. Crash and orphan recovery

- **Service crash:** runners continue (separate session); on restart the service reconciles.
- **Runner crash:** its worker groups may survive as orphans. Reconciliation validates each
  recorded worker; valid orphans are terminated (SIGTERM → SIGKILL) and logged; the assessment
  becomes `INTERRUPTED`.
- **Host reboot/sleep:** boot session change → all records `LOST`; assessments `INTERRUPTED`.
  Sleep without reboot: heartbeats resume; time-gap detection marks "host slept" in the event log.
- **SQLite durability:** WAL mode; state transitions with `synchronous=FULL`; `PRAGMA
  integrity_check` at startup; corrupted DB → read-only mode with recovery instructions.

## 6. Concurrency

- One runner per assessment; a global **Deep lock** (SQLite row + advisory file lock) allows one
  active Deep assessment by default; Quick/Standard limited by `max_concurrent_assessments`
  (default 2) and per-tool semaphores (e.g. one ZAP, one browser/GUI automation globally).
- GUI automation has a host-wide exclusive lock because it uses the shared desktop session.
- Bounded worker pools inside a runner for independent work units (default 2 scanner workers,
  1 model session) — designed in, conservative by default.

## 7. Non-interference with unrelated processes

SAFE never signals, suspends or reprioritises processes it did not start — including any `claude`,
Claude Desktop, Claude Status, Power Guard, browser or Python process belonging to the owner.
`renice`/`taskpolicy` is applied only to SAFE-owned workers (e.g. background QoS for scanners).
