# Web console design

Status: M0 design. Foundational screens arrive in M1–M2 (status/monitoring for lifecycle
validation); M6 is the complete console acceptance milestone.

## 1. Architecture

- Next.js (App Router) + React + TypeScript + Tailwind CSS + shadcn/ui, built with
  `output: "export"` into static assets that `safe serve` serves. No Node.js at runtime
  (ADR-0003). Client-side data fetching against `/api/v1/*` and SSE at `/api/v1/events`.
- No credentials or tokens in `localStorage`/`sessionStorage`/IndexedDB. Authentication is an
  HttpOnly, `SameSite=Strict`, `Path=/` session cookie; CSRF token delivered in a response body
  and sent in `X-SAFE-CSRF` on mutations.
- Strict CSP: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:;
  connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`. No inline scripts
  (static export configured without inline runtime where possible; otherwise hashed).
- All user/target/model-derived strings rendered as text; no `dangerouslySetInnerHTML`; Markdown
  in findings rendered with a sanitizing renderer that disables raw HTML and links to non-http(s).

## 2. Information architecture

```mermaid
flowchart LR
    D[Dashboard] --> N[New assessment wizard]
    D --> L[Assessments list]
    L --> M[Live monitor]
    M --> R[Results]
    R --> F[Finding detail]
    D --> T[Targets]
    D --> S[Settings]
    D --> H[Health & tools]
```

## 3. Dashboard (UI-01)

Cards: service health (version, uptime, DB OK, evidence store free space), engine/runner health
(active runners with heartbeat age), scanners (present/missing/version), AI providers (adapter,
CLI version, auth status, plan facts as reported, spend-authorization state), active assessments,
recent outcomes with gate recommendation, findings by severity (confirmed vs suspected split),
resource utilization (system CPU load, memory pressure level, disk free; per-runner CPU/RSS).

## 4. Live monitoring (UI-04/05/06)

| Field | Source |
|---|---|
| Assessment ID, target, commit, snapshot hash | assessment record |
| Start time, elapsed time | timestamps (monotonic + wall) |
| Lifecycle state, current phase, completed/pending phases | state machine |
| Current worker (scanner/model/adapter) and activity | worker record |
| Most recent meaningful output | last `progress` event (redacted) |
| Last heartbeat; time since last meaningful progress | heartbeat vs progress timestamps |
| Requested and verified model | model evidence record |
| Work units: completed / pending / failed (counts) | planner |
| Findings: discovered / verified | findings store |
| Warnings, errors, blockers | events |
| Redacted live log | event stream (log level filter) |
| CPU / memory / disk | runner sampling (psutil-equivalent) |
| AI usage | turns, tokens, notional cost **as reported by the provider**, labelled as such |

**Activity indicator semantics** (never a fabricated percentage):

| Indicator | Condition |
|---|---|
| Progressing | A `progress` event within the phase's expected interval (e.g. finished work unit, new finding, model turn completed, scanner output bytes growing) |
| Working (no measurable progress yet) | Heartbeat fresh, no progress event within interval |
| Waiting for dependency | Worker blocked on an external dependency (provider rate limit, tool download disabled, target not reachable), with reason |
| Waiting for approval | State `WAITING_FOR_APPROVAL` with the approval request card |
| Suspected stall | Heartbeat fresh but no progress for > stall threshold (phase-specific, default 10 min), or heartbeat stale > 60 s → shown amber/red with "inspect" actions |

A determinate bar is shown only for counted work units ("12 of 40 work units"), never as time
estimates.

## 5. Lifecycle controls (UI-07)

| Control | Enabled when | Confirmation |
|---|---|---|
| Start | Valid configuration; target authorized; no other Deep assessment active (default) | Summary of scope; separate explicit checkbox for active testing |
| Graceful stop | RUNNING / WAITING_* / PREPARING | Simple confirm |
| Force stop | STOPPING longer than grace or owner choice | Typed confirmation "FORCE STOP", list of owned processes to be terminated |
| Resume | STOPPED / INTERRUPTED / FAILED with valid checkpoint | Shows what will be re-run |
| Retry phase | Phase FAILED | Shows retry count and reason |
| Approve / reject | WAITING_FOR_APPROVAL | Shows exact action, target, risk |
| Delete evidence | Terminal states | Typed confirmation; reports retention policy; moves to quarantine first |

Pause is **not** offered in v1: suspending model sessions or scanners is not reliably resumable;
"Stop" + "Resume from checkpoint" is the honest equivalent (ADR-0007).

## 6. Settings (UI-09)

Authorized repositories (add via native folder picker in CLI `safe target add PATH` or a console
dialog that accepts a path string validated server-side), storage locations (read-only display;
change via CLI with migration), tool locations, model providers (no secrets displayed or stored in
the browser; API keys entered only via CLI into Keychain), default profiles, reasoning
preferences, resource limits, evidence retention, logging/redaction, service operation (port,
LaunchAgent toggle), sleep prevention, release gate policies.

## 7. Results (UI-08)

Executive summary; gate recommendation with the policy rules that drove it; findings table with
search, filter (severity, status, component, CWE, ASVS, scanner/AI source, confidence) and sort;
grouped views by severity/component; finding detail (description, root cause, prerequisites,
trust boundary, evidence list with hashes and viewers, source references with snippet, CVSS 4.0
vector and score, remediation, regression test, history, risk acceptance); threat model view;
supply chain (SBOM summary, vulnerable dependencies); ASVS matrix; coverage and exclusions;
limitations; remediation/validation history; exports.

## 8. Accessibility and responsiveness

Keyboard navigable, visible focus, ARIA via shadcn/Radix primitives, color never sole state
indicator (icons + text), `prefers-color-scheme` dark mode with manual override, layouts usable
from 1024 px width; tables collapse to cards on narrow screens.
