# Resource management

Status: M0 design.

## 1. Host baseline (verified 2026-12-01)

Reference host class: Apple silicon laptop, 24 GiB unified memory, macOS 27. On the development
host, free disk space was the tightest resource at M0 inspection; defaults below are chosen
accordingly and are configurable.

## 2. Defaults

| Resource | Default | Enforcement |
|---|---|---|
| Concurrent assessments | 2 total, **1 Deep** | Engine locks |
| Scanner workers per runner | 2 | Semaphore |
| Model sessions per runner | 1 (no parallel model sessions) | Semaphore |
| Model turns per phase | Profile-specific cap (e.g. 40 Deep review, 60 dynamic) | Budget ledger |
| Notional model cost per assessment | Cap required when spend class ≠ included | Budget ledger; stop issuing turns at cap |
| Worker CPU priority | Background QoS (`taskpolicy -b` equivalent) for scanners | Applied to owned processes only |
| Worker memory | 4 GiB soft per worker (RSS sampled; terminate + record limitation if exceeded twice) | Supervision watchdog |
| Total runner memory | 8 GiB | Watchdog; pause scheduling under memory-pressure "warn" |
| Disk per assessment | 10 GiB budget; preflight requires 2× free | Preflight + periodic check; stop new work below 5 GiB free |
| Container limits | `--cpus 4 --memory 4g` | Docker flags |
| Request rates (dynamic) | 5 req/s, burst 10 per target | Token bucket |
| Timeouts | Operation 30 s; scanner 30 min; phase 4 h; assessment 24 h | Supervision |

The engine reads macOS memory pressure (`kern.memorystatus_vm_pressure_level`) and pauses
scheduling new work units at "warn", resuming at "normal" (shown as WAITING_FOR_DEPENDENCY:
"host memory pressure").

## 3. No polling of costly APIs

- Model turns are only issued for planned work units or adaptive steps; no keep-alive turns.
- Provider status is read from local CLI (`claude --version`, `claude auth status`) — no model
  call — and only on demand or every 10 minutes while the dashboard is open.
- SSE pushes events; the console never polls the API faster than every 5 s for fallbacks.

## 4. Sleep prevention (assessment-scoped, optional)

| Concept | macOS behaviour | SAFE handling |
|---|---|---|
| Idle system sleep | Prevented by `PreventUserIdleSystemSleep` assertion | Option `keep_awake: system` |
| Display sleep | Prevented by `PreventUserIdleDisplaySleep` | Option `keep_awake: display` (needed for GUI phases) |
| Screen saver / screen lock | Governed by screen saver and lock settings; an assertion is **not assumed** to prevent the lock | SAFE detects a locked session and pauses GUI phases (`WAITING_FOR_DEPENDENCY: screen locked`); never changes lock settings |
| Lid close (no external display) | System sleeps regardless of idle assertions | Detected via wake/sleep notifications; phases resume after wake; documented |
| Forced sleep / shutdown | Not preventable | Assessment becomes INTERRUPTED if processes die; resumable |

Implementation: the runner spawns an **owned** `caffeinate -i [-d] -w <runner-pid>` (or creates an
IOKit assertion directly via a helper) only while the assessment is in an active state. The
assertion is released on any terminal or waiting-for-approval state (configurable) and
automatically when the runner exits (`-w`). `pmset -g assertions` is read to verify, and the
verification result is displayed — intent alone is not reported as success.

Coexistence with Claude Status Power Guard (verified by read-only inspection): Power Guard holds
its own named assertions while Claude Code sessions report work through hooks. SAFE runs
`claude` with hooks disabled (`--safe-mode`), so Power Guard will **not** see SAFE's model
sessions; SAFE therefore holds its own assertion. macOS assertions are additive; SAFE never
reads, modifies, releases or signals Power Guard state or processes. (Power Guard supports
leases for detached jobs; SAFE does not use them in v1 to avoid coupling to another product.)

## 5. GUI automation conflicts

A host-wide GUI lock serializes all desktop/browser-visible automation. Headless browsers do not
take the GUI lock. GUI phases check: session unlocked, display awake, required TCC permissions,
no other SAFE GUI phase active; otherwise they wait with an explicit reason.

## 6. Network interruptions

Provider and dependency calls classify connection errors as transient; the phase moves to
WAITING_FOR_DEPENDENCY with backoff (max 30 min) instead of failing, and the console shows the
last error.
