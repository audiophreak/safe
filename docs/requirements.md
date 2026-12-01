# Requirements

Status: M0 baseline, 2026-12-01; M1 additions (BILL, INT) 2026-12-01 from owner decisions D3/D5. Requirement IDs are stable and referenced by
[requirements-traceability.md](requirements-traceability.md) and
[acceptance-criteria.md](acceptance-criteria.md). Keywords: **MUST** (mandatory for v1.0.0),
**SHOULD** (recommended for v1.0.0, deviation documented), **MAY** (optional/future).

## 1. Product scope

SAFE assesses applications built with the owner's AI-assisted Developer Platform and
independently developed applications. It combines deterministic scanning, architecture discovery,
threat modeling, AI-assisted white-box review, AI-directed dynamic testing, evidence validation
and release-readiness evaluation, operated through a loopback web console and an equivalent CLI.

Operational sequence (fixed): (1) reference fixtures → (2) SAFE self-assessment → (3) Claude
Status (M10) → (4) refinements (M11) → (5) Target B, a private full-stack web application (M12).
No operational assessment of either real application before M10/M12.

## 2. Discovery results (verified, read-only, 2026-12-01)

| Project | Verified characteristics | Relevance |
|---|---|---|
| developer-platform | Python ≥3.12 CLI `devkit` (uv, hatchling, exact pins, `exclude-newer` two-week buffer, pytest); Copier templates; MIT; CI with SHA-pinned actions, `permissions: contents: read`, `persist-credentials: false`, JUnit evidence upload; strict no-`rm -rf` rule | Conventions adopted for SAFE (packaging, pinning, CI hygiene, destructive-command rules). Future: `devkit` could register generated apps as SAFE targets. |
| web-core-template | Copier template for Next.js web apps (Zod, REST API, Better Auth, Postgres/Supabase options) | Defines the Next.js/React/TypeScript P0 profile's expected architecture. |
| native-ios-template | Copier add-on for a SwiftUI iOS app, typed API client, Keychain | P2 native iOS profile input. |
| developer-platform-wiki | Zensical manual (`zensical.toml`, `zensical>=0.0.20,<0.1`, uv) | SAFE's manual uses the same toolchain and can be linked from the wiki. |
| Claude Status (`claude-status`, `audiophreak/claude-status`, v1.2.0) | Swift 6 package, macOS 14+, arm64; no third-party dependencies. Targets: Core library, `claude-status-hook` (Claude Code lifecycle hook, reads stdin JSON, atomic per-session files with `flock` + `rename(2)`), `claude-status-ctl` (edits `~/.claude/settings.json`), SwiftUI `MenuBarExtra` app, `claude-power-guard` (per-user LaunchAgent holding IOKit power assertions, PID + start-time liveness via libproc). Ad-hoc signed, hardened runtime, no entitlements, not notarized; release zips with SHA256SUMS and build-provenance attestation. No listening ports, no network. | Drives the P0 native macOS + local process security profile and the Claude Status assessment profile ([macos-assessment-profile.md](macos-assessment-profile.md)). Its hooks fire for every Claude Code session SAFE starts unless SAFE isolates configuration (see ADR-0006). Its Power Guard already holds sleep assertions during Claude work (see [resource-management.md](resource-management.md)). |
| Target B (private repository) | Full-stack TypeScript web application with a PostgreSQL database, REST API, authentication, background jobs, file imports, containerized deployment and GitHub Actions. Details are kept in the owner's private planning notes (outside this repository) because the repository is private. | Drives the Next.js full-stack, REST API, database, container, file-parsing and supply-chain profiles. Assessed only at M12 from an isolated snapshot with synthetic data. |
| One further owner project | Excluded from all activities by instruction; not inspected. | — |

No credentials, local environment files, private instruction files or runtime state of any project were read.

## 3. Functional requirements

### 3.1 Architecture (ARC)

| ID | Requirement | Level |
|---|---|---|
| ARC-01 | Separate components: web frontend, local API/lifecycle controller, orchestration engine, state/persistence, standards engine, scanner adapters, model adapters, dynamic adapters, evidence normalization, findings, reporting, release governance | MUST |
| ARC-02 | CLI and web console use the same engine, state model and authorization layer; no assessment logic in the console | MUST |
| ARC-03 | Core is technology-agnostic; technology knowledge lives in profiles and adapters | MUST |
| ARC-04 | Extensible via profile, scanner-adapter and model-adapter plug-in contracts | MUST |
| ARC-05 | No microservices, external databases or distributed infrastructure | MUST |
| ARC-06 | Engine, CLI and headless operation work on Linux; native macOS features degrade with explicit "not available" status | MUST |
| ARC-07 | Installed operation needs no development-mode web server | MUST |

### 3.2 Local hosting (HOST)

| ID | Requirement | Level |
|---|---|---|
| HOST-01 | Bind to 127.0.0.1 (and optionally ::1) only; refuse non-loopback binds unless a future explicit, documented override exists | MUST |
| HOST-02 | Configurable port, default 48765; detect conflicts | MUST |
| HOST-03 | Stable URL `http://127.0.0.1:48765/` | MUST |
| HOST-04 | Local session authorization (one-time launch token → HttpOnly, SameSite=Strict cookie) | MUST |
| HOST-05 | Host header allowlist (DNS-rebinding defence) and Origin validation on every request incl. SSE | MUST |
| HOST-06 | CSRF protection on all state-changing requests (custom header + Origin + double-submit token) | MUST |
| HOST-07 | No permissive CORS (no CORS headers at all by default) | MUST |
| HOST-08 | No sudo or privileged processes for routine operation | MUST |
| HOST-09 | Assessments independent of browser tab lifetime; reconnect without state loss | MUST |
| HOST-10 | Recover persisted state after service interruption | MUST |
| HOST-11 | Documented start, stop, restart, upgrade, uninstall | MUST |
| HOST-12 | Optional per-user LaunchAgent, off by default; never auto-start at login unless configured | SHOULD |
| HOST-13 | `safe serve` / `safe open` convenience commands | MUST |

### 3.3 Web console (UI)

| ID | Requirement | Level |
|---|---|---|
| UI-01 | Dashboard: version, service/engine/worker health, scanners, AI providers, assessments, outcomes, severity summary, release recommendations, resource use | MUST |
| UI-02 | Assessment configuration: register repository, select target/ref/snapshot, review detected architecture, profiles, depth, baseline, model per phase, phases/scanners, resource limits, scope review, dynamic-test approval, start | MUST |
| UI-03 | Repository selection only among registered/authorized paths; no free-form browser paths | MUST |
| UI-04 | Live monitoring fields listed in [web-console-design.md](web-console-design.md) §4 | MUST |
| UI-05 | No fabricated percentages/ETAs; indeterminate indicators with measurable activity | MUST |
| UI-06 | Distinguish active worker, measurable progress, waiting for dependency, waiting for approval, suspected stall | MUST |
| UI-07 | Lifecycle controls (start, graceful stop, force stop, resume, retry phase, logs, results) reflecting backend capability; confirmations for consequential operations | MUST |
| UI-08 | Results: summary, gate, grouped findings, references, confirmed vs suspected, evidence, confidence, CVSS, remediation, regression tests, threat model, supply chain, ASVS matrix, coverage, limitations, history; search/filter/sort; export MD/JSON/CSV/HTML/SARIF | MUST |
| UI-09 | Settings areas listed in [web-console-design.md](web-console-design.md) §6; no credentials in browser storage | MUST |
| UI-10 | Responsive, dark-mode capable, accessible (WCAG 2.2 AA target) | SHOULD |

### 3.4 Lifecycle and supervision (LC)

| ID | Requirement | Level |
|---|---|---|
| LC-01 | Persistent assessment state machine with the 13 states in [assessment-lifecycle.md](assessment-lifecycle.md) | MUST |
| LC-02 | Separate assessment, phase and worker states | MUST |
| LC-03 | Persistent assessment IDs, phase execution IDs, idempotent start (idempotency key) | MUST |
| LC-04 | Atomic transitions, durable checkpoints, append-only structured event log | MUST |
| LC-05 | Worker heartbeats and meaningful-progress timestamps | MUST |
| LC-06 | Process-group ownership; PID + start-time identity validation before signalling; never kill by name | MUST |
| LC-07 | Graceful cancellation with bounded shutdown, then force termination of owned workers only | MUST |
| LC-08 | Stopped assessments issue no further requests, model turns or scanner operations | MUST |
| LC-09 | Orphan recovery; safe resume; retry semantics; failure propagation; cleanup | MUST |
| LC-10 | Preserve findings, logs, checkpoints after cancellation/failure | MUST |
| LC-11 | One active Deep assessment by default; bounded parallel workers designed in | MUST |
| LC-12 | Document where provider-side cancellation cannot be guaranteed | MUST |

### 3.5 AI assessment (AI)

| ID | Requirement | Level |
|---|---|---|
| AI-01 | Provider/model never hard-coded; configurable adapter, explicit model and effort per phase | MUST |
| AI-02 | Structured I/O validated against JSON Schema; versioned prompts; session IDs, continuation and recovery; context-window management; persistent ledger | MUST |
| AI-03 | Engine-enforced tool authorization; evidence collection; output validation; challenge passes; alternative-model assessment; remediation verification | MUST |
| AI-04 | Claude Code adapter first, using the unmodified `claude` binary; Agent SDK evaluated | MUST |
| AI-05 | No OAuth token extraction or unsupported authentication; API-key provider only when explicitly configured | MUST |
| AI-06 | No paid API billing or usage-credit spend without explicit owner authorization recorded in configuration | MUST |
| AI-07 | Record requested and effective model; pause phase (WAITING_FOR_APPROVAL) if unavailable; never silently substitute | MUST |
| AI-08 | Context isolation: scoped, minimized, redacted context; untrusted-content handling; no target hooks/MCP/agent settings; process- and filesystem-level enforcement | MUST |

### 3.5a Model usage billing (BILL) — owner decision D3

| ID | Requirement | Level |
|---|---|---|
| BILL-01 | Paid model usage requires explicit owner authorization recorded in configuration (who, when); off by default | MUST |
| BILL-02 | Billing facts are recorded per provider (none, subscription, usage credits, API metered, unknown) | MUST |
| BILL-03 | Paid usage requires configured spend limits (USD; optional turn/usage limits) | MUST |
| BILL-04 | Subscription usage and metered charges are kept distinct in configuration, ledgers and reports | MUST |
| BILL-05 | No silent model substitution: the effective model must equal the requested model or the phase pauses | MUST |
| BILL-06 | No automatic paid fallback (configuration invariant; `--fallback-model` never passed) | MUST |
| BILL-07 | Fail closed: when billing authorization or attribution cannot be established, no model call is made | MUST |
| BILL-08 | Reports state honestly whether a spending limit is provider-enforced or only a SAFE estimate, and when provider-side enforcement or attribution cannot be verified; an estimated token budget is never presented as a provider-enforced cap | MUST |

### 3.5b Provider integration (INT) — owner decision D5

| ID | Requirement | Level |
|---|---|---|
| INT-01 | Provider-independent architecture supporting manual Claude Code workflows, a locally installed unmodified Claude Code adapter (only if permitted usage is verified), an explicitly configured API-provider adapter, and deterministic offline operation without any provider | MUST |
| INT-02 | SAFE never collects, extracts, stores or intermediates Claude subscription credentials | MUST |
| INT-03 | SAFE makes no claim of provider approval for its integration; the supported integration and authentication design is decided at the M4 gate | MUST |
| INT-04 | Tests run without any model provider (deterministic fake adapter, synthetic responses) | MUST |

### 3.6 Dynamic testing (DYN)

| ID | Requirement | Level |
|---|---|---|
| DYN-01 | AI-directed hypothesis → bounded test → evidence → evaluation → adaptation loop | MUST |
| DYN-02 | Adapters: HTTP/REST, OpenAPI, Playwright browser, ZAP, schema-based API testing, local process, filesystem (isolated), process/IPC/socket observation, regression tests | MUST |
| DYN-03 | Native macOS app and GUI automation adapters with permission detection | SHOULD (v1: accessibility-tree and process-level; visual GUI automation MAY) |
| DYN-04 | Authorization manifest, isolated environment, synthetic data, egress allowlist, rate limits, resource limits, timeouts, controlled storage, cleanup, target validation | MUST |
| DYN-05 | Model output alone never confirms a finding; engine enforces tools and targets | MUST |
| DYN-06 | WAITING_FOR_APPROVAL when human authorization or a macOS permission is required | MUST |

### 3.7 Profiles (PROF)

| ID | Requirement | Level |
|---|---|---|
| PROF-01 | P0: native macOS desktop/menu-bar apps; Swift/Objective-C; Next.js/React/TypeScript full stack; REST APIs; software supply chain; local application and process security | MUST |
| PROF-02 | P1: Python; shell scripts; containers; local database apps; macOS launch services/background processes | SHOULD |
| PROF-03 | P2: native iOS; IaC; cloud-native; AI-enabled apps; more languages | MAY |
| PROF-04 | Promotions from discovery: **macOS LaunchAgents/background processes** and **shell scripts** promoted to P0 (Claude Status ships a LaunchAgent service and shell install scripts); **PostgreSQL/database** and **containers** promoted to P0-before-M12 (Target B) | MUST |
| PROF-05 | Claude Status profile topics (brief §11) and Target B topics (brief §12) are covered by profile requirement sets | MUST |

### 3.8 Standards (STD)

| ID | Requirement | Level |
|---|---|---|
| STD-01 | Versioned catalog import with provenance, integrity hash, licence, IDs, applicability, levels, mappings, reproducibility, controlled updates | MUST |
| STD-02 | Official machine-readable sources only; no AI-generated copies of requirements | MUST |
| STD-03 | No silent substitution of drafts for finals; exact versions recorded per assessment | MUST |
| STD-04 | ASVS/MASVS never represented as complete native macOS standards | MUST |

### 3.9 Depths, tooling, evidence, gates (DEP, TOOL, EVD, GATE)

| ID | Requirement | Level |
|---|---|---|
| DEP-01 | Quick, Standard, Deep as defined in brief §14 | MUST |
| DEP-02 | Active testing needs explicit authorization at every depth | MUST |
| TOOL-01 | Common scanner adapter interface (discovery, version, targets, validation, invocation, results, exit codes, timeouts, cancellation, evidence, normalization, errors/coverage) | MUST |
| TOOL-02 | Scanner failure never interpreted as clean | MUST |
| TOOL-03 | Mandatory/recommended/optional tool tiers with documented rationale | MUST |
| EVD-01 | Normalized findings schema (fields in [evidence-and-data-model.md](evidence-and-data-model.md)) | MUST |
| EVD-02 | Verification status taxonomy (8 states) | MUST |
| EVD-03 | Assessment manifest | MUST |
| EVD-04 | Evidence hashing, provenance, normalization, deduplication, traceability | MUST |
| EVD-05 | ASVS requirement-level PASS / FAIL / NOT APPLICABLE / NOT TESTED / PARTIALLY VERIFIED | MUST |
| EVD-06 | Never claim compliance from absence of findings | MUST |
| GATE-01 | GO, CONDITIONAL GO, NO-GO, INSUFFICIENT EVIDENCE with default blocking policy | MUST |
| GATE-02 | Risk acceptance with rationale, owner, date, scope, expiry/review | MUST |
| GATE-03 | Never deploys or authorizes production releases | MUST |

### 3.10 Data protection, public repo, resources, CLI, CI, validation, docs

| ID | Requirement | Level |
|---|---|---|
| DATA-01 | Public framework source separate from private state (`~/Library/Application Support/SAFE`) and evidence (`~/SecurityAssessments`) | MUST |
| DATA-02 | 0700/0600 permissions, secure creation (O_EXCL/O_NOFOLLOW), path containment, symlink escape protection | MUST |
| DATA-03 | Redaction, sensitivity classification, retention, controlled deletion, backup/restore, sanitized exports | MUST |
| DATA-04 | Reports protected against script injection (CSP, escaping, no raw HTML from evidence) | MUST |
| DATA-05 | Additional credentials only in macOS Keychain (Linux: Secret Service or env), never in SQLite or browser | MUST |
| PUB-01 | Licence, README, SECURITY, CONTRIBUTING, .gitignore, secret detection, sanitized samples, pinning, least-privilege Actions, untrusted-PR handling, release provenance, SBOM, dependency monitoring, branch rules | MUST |
| PUB-02 | Public-release validation over source, docs, history, workflows, artifacts | MUST |
| PUB-03 | No publication without passing checks and owner authorization | MUST |
| RES-01 | Configurable CPU/memory/disk/concurrency/model-usage limits with conservative defaults | MUST |
| RES-02 | Optional assessment-scoped sleep prevention; distinguishes system sleep, display sleep, screen lock; releases on any terminal state; coordinates with Claude Power Guard | SHOULD |
| RES-03 | Detect unlocked GUI session for native GUI tests and report accurately | MUST |
| CLI-01 | Commands: doctor, init, discover, plan, scan, review, assess, status, stop, resume, report, verify, gate, self-test, serve, shutdown, open (+ refinements) | MUST |
| CLI-02 | Documented semantics, I/O, exit codes, authorization, transitions, errors, JSON output | MUST |
| CI-01 | Local validation, pre-commit checks, reproducible builds, test suites, security regression, release validation, supply-chain checks, documented CI usage | MUST |
| VAL-01 | Test categories in [validation-strategy.md](validation-strategy.md) | MUST |
| VAL-02 | Vulnerable and hardened fixtures with ground truth; measured TP/FP/FN, CWE coverage, severity accuracy, evidence quality, ASVS mapping accuracy, AI consistency, reproducibility | MUST |
| VAL-03 | Independent security assessment of SAFE itself | MUST |
| DOC-01 | Zensical operating manual with the chapters in [milestone-roadmap.md](milestone-roadmap.md) M9 | MUST |

## 4. Non-functional requirements

| ID | Requirement |
|---|---|
| NFR-01 | Engine idle CPU < 1 % and RSS < 300 MiB with the service running and no assessment active |
| NFR-02 | Console event latency (engine event → browser) p95 < 1 s on loopback |
| NFR-03 | Crash recovery: after `kill -9` of the service, restart reconciles all assessments to a correct state within 10 s |
| NFR-04 | Deterministic scanner phases reproducible: same snapshot + same tool versions + same config → identical normalized findings (excluding timestamps) |
| NFR-05 | Default assessment disk budget 10 GiB; refuse to start when free space < 2× budget |

## 5. Explicit non-goals for v1.0.0

- Multi-user or networked deployment; remote agents; cloud hosting.
- Automatic deployment or release authorization.
- Testing of production systems or third-party services.
- Representing any result as a certification or compliance attestation.
