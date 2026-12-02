# Architecture

Status: M0 design; the engine foundation (CLI, service, controller, runner, store, supervision,
policy, adapter contracts) is implemented in M1 — see [m1-implementation.md](m1-implementation.md).
Decisions are recorded in [adr/](adr/).

## 1. Overview

SAFE is one Python distribution (`safe-assessment-framework`, import package `safe_framework`,
command `safe`; ADR-0001) providing a CLI, a loopback API service and an
assessment runner, plus a statically exported web console served by the API service. There is
no Node.js server at runtime, no external database, and no network listener other than the
loopback API.

```mermaid
flowchart TB
    subgraph Browser["Browser (same machine)"]
        UI["Web console<br/>Next.js static export"]
    end
    subgraph Service["safe serve — local API & lifecycle controller (FastAPI, 127.0.0.1)"]
        GW["Security gateway<br/>Host/Origin · session · CSRF"]
        API["REST + SSE API"]
        CTL["Lifecycle controller<br/>(start/stop/resume/reconcile)"]
    end
    CLI["safe CLI (Typer)"]
    subgraph Runner["safe-runner (one process group per assessment)"]
        ORC["Orchestration engine<br/>phase graph · checkpoints"]
        STD["Standards engine"]
        SCN["Scanner adapters"]
        MOD["Model adapters"]
        DYN["Dynamic testing adapters"]
        EVD["Evidence normalizer"]
        FND["Findings manager"]
        GOV["Release governance"]
        RPT["Report generator"]
    end
    DB[("SQLite (WAL)<br/>~/Library/Application Support/SAFE/state.db")]
    EV[("Evidence store<br/>~/SecurityAssessments/&lt;id&gt;/")]
    UI -- "HTTPS-less loopback HTTP, cookie session" --> GW --> API --> CTL
    CLI -- "local API when the service runs" --> API
    CLI -- "direct engine calls (headless / Linux / CI)" --> ORC
    CTL -- "spawn / signal owned process group" --> Runner
    ORC --> STD & SCN & MOD & DYN
    SCN & MOD & DYN --> EVD --> FND --> GOV --> RPT
    Runner -- "transactions, events, heartbeats" --> DB
    Runner -- "content-addressed artifacts" --> EV
    API -- "reads state, tails events" --> DB
```

## 2. Components and boundaries

| Component | Package (planned) | Responsibility | Must not |
|---|---|---|---|
| CLI | `safe.cli` | Typer commands; talks to the service API when running, else calls `safe.engine` directly | Contain assessment logic |
| Local API & lifecycle controller | `safe.service` | FastAPI app; security gateway; REST + SSE; spawns/signals runners; reconciliation at startup | Run scanners or models in-process |
| Web console | `web/` → built into `safe/service/static/` | Presentation only; all actions via API | Hold credentials; compute findings/gates |
| Orchestration engine | `safe.engine` | Phase graph, state machine, checkpoints, retries, work units, budgets | Trust model output for authorization |
| State & persistence | `safe.store` | SQLite schema, migrations, atomic transitions, event log | Store raw secrets |
| Standards engine | `safe.standards` | Catalog import, integrity, applicability, mapping, coverage matrix | Generate requirement text |
| Scanner adapters | `safe.adapters.scanners.*` | Uniform contract around external tools | Interpret failure as clean |
| Model adapters | `safe.adapters.models.*` | Provider-neutral sessions, structured output, model verification | Grant tools; read credential stores |
| Dynamic adapters | `safe.adapters.dynamic.*` | HTTP/OpenAPI/browser/ZAP/process/IPC/macOS testing within manifest scope | Reach hosts outside the egress allowlist |
| Policy enforcement point | `safe.policy` | Authorization manifest, tool allowlists, path containment, egress policy, rate limits; aggressiveness ceilings P1–P5, environment ceilings, approval binding (ADR-0018/0019) | Be bypassable by adapters (single choke point) |
| Target registry | `safe.policy.targets` (M1) → typed target identities (M3/M5) | Target kinds, immutable identities, runtime environments, differences, correlations (ADR-0017) | Treat a mutable reference (tag, URL) as an identity |
| Evidence | `safe.evidence` | Hashing, provenance, redaction, classification, dedupe | Delete evidence outside retention rules |
| Findings | `safe.findings` | Normalized findings, verification status, history | Upgrade status without evidence |
| Governance | `safe.governance` | Gate policies, risk acceptance | Deploy or authorize releases |
| Reporting | `safe.reporting` | MD/JSON/CSV/HTML/SARIF exports; sanitization | Render untrusted HTML |
| Profiles | `profiles/*.yaml` | Technology profiles: detectors, phases, scanners, requirement sets | Contain executable code |

## 3. Process model

- **`safe serve`**: one long-lived Python process (uvicorn, single worker) on 127.0.0.1. It can be
  restarted at any time without affecting running assessments.
- **`safe-runner`**: one process per active assessment, started with `start_new_session=True`
  (new session and process group). It owns all scanner, model and dynamic-test subprocesses,
  which inherit its process group or are placed in recorded child groups. It writes heartbeats and
  events to SQLite and evidence to the evidence store. See [process-supervision.md](process-supervision.md).
- **Reconciliation**: at service start and every 15 s, the controller compares recorded runner
  identities (PID + start time + process-group ID + boot session) with the live process table
  and moves assessments whose runner disappeared to `INTERRUPTED`.
- **Headless/Linux/CI**: `safe assess --foreground` runs the runner in the CLI process tree with
  the same engine, store and policies; no service needed.

## 4. Data flow of an assessment

```mermaid
sequenceDiagram
    participant U as Owner (console/CLI)
    participant C as Lifecycle controller
    participant R as Runner
    participant P as Policy enforcement
    participant T as Tools / models / test targets
    participant S as Store + evidence
    U->>C: create assessment (target, ref, profiles, depth, models, scope)
    C->>S: CREATED (idempotency key)
    C->>R: spawn (QUEUED → PREPARING)
    R->>S: snapshot target (git archive of commit → read-only workspace), hash it
    R->>R: build plan: phases × work units from profiles + depth
    loop each work unit
        R->>P: request action (tool, args, paths, hosts)
        P-->>R: allow / deny / needs approval
        alt needs approval
            R->>S: WAITING_FOR_APPROVAL (reason)
            U->>C: approve / reject
        end
        R->>T: execute (bounded, timed, cancellable)
        T-->>R: output
        R->>S: evidence (hash, provenance), normalized findings, checkpoint, event
    end
    R->>S: coverage matrix, challenge pass, gate recommendation, manifest
    R->>S: COMPLETED / COMPLETED_WITH_LIMITATIONS
```

## 5. Target snapshot model

- A target is a **registered repository** (path stored in settings; must be a Git repository).
- An assessment always runs against an immutable **snapshot**: `git archive <commit>` extracted to
  `~/SecurityAssessments/<assessment-id>/snapshot/` (files 0400/0500, directories 0500), plus a
  manifest of file hashes. Uncommitted changes are only included with an explicit
  `--include-working-tree` option and are hashed separately.
- Scanners and models read the snapshot, never the live repository. Dynamic tests run against a
  build of the snapshot in an isolated workspace or an owner-declared test instance.
- The live repository is never written to.

## 6. Technology stack decision summary

| Area | Choice | Notes |
|---|---|---|
| Engine language | Python 3.13+ (3.14 verified locally) | ADR-0002 |
| Env/deps | uv, exact pins, `exclude-newer` buffer, `uv.lock` | Developer Platform convention |
| CLI | Typer | |
| API | FastAPI + uvicorn (single worker) + `sse-starlette` style SSE | ADR-0004 |
| Validation/schemas | Pydantic v2 → exported JSON Schema (2020-12) | ADR-0008 |
| Persistence | SQLite (WAL, `synchronous=FULL` for transitions) | ADR-0005 |
| Frontend | Next.js + React + TypeScript + Tailwind + shadcn/ui, **static export** | ADR-0003 |
| Progress | Server-Sent Events with `Last-Event-ID` replay from the event log | ADR-0004 |
| Config | YAML (human), validated by Pydantic | |
| Tests | pytest, Vitest, Playwright | |
| Docs | Zensical + Mermaid | Same as developer-platform-wiki |
| Interchange | JSON Schema, SARIF 2.1.0, CycloneDX 1.7 (SPDX 2.3 optional) | |
| Versioning | Semantic Versioning 2.0.0 | |

## 7. Repository structure (proposed)

Planned layout (M1 implements `src/safe_framework/{cli,service,engine,store,policy,supervision,adapters}`,
`tests/`, `tools/`, `examples/`, `.github/workflows/`; the rest arrives with later milestones):

```text
safe/                         # repository (local workspace: ~/Developer/application-security-framework during M1)
├── src/safe_framework/       # Python package (engine, CLI, service, adapters)
│   ├── cli/                  # Typer commands
│   ├── service/              # FastAPI app, security gateway, SSE, static console
│   ├── engine/               # orchestration, state machine, checkpoints, planner
│   ├── store/                # SQLite schema, migrations, repositories
│   ├── policy/               # authorization manifest, containment, egress, tool allowlists
│   ├── supervision/          # process groups, identity validation, power assertions
│   ├── standards/            # catalog importers, applicability, coverage
│   ├── adapters/
│   │   ├── scanners/         # semgrep, osv, gitleaks, ...
│   │   ├── models/           # claude_code, anthropic_api (opt-in), fake (tests)
│   │   └── dynamic/          # http, openapi, playwright, zap, process, macos
│   ├── evidence/             # hashing, redaction, provenance
│   ├── findings/             # normalization, dedupe, verification status
│   ├── governance/           # gate policies, risk acceptance
│   └── reporting/            # exporters and templates
├── web/                      # Next.js console source (static export)
├── profiles/                 # technology assessment profiles (YAML, no code)
├── policies/                 # release-gate policies (YAML)
├── prompts/                  # versioned assessment prompts + output schemas
├── rules/                    # SAFE-authored scanner rules (e.g. Semgrep), licensed with SAFE
├── schemas/                  # generated JSON Schemas (finding, manifest, events, ...)
├── standards/                # catalog source descriptors (URLs, hashes, licences) — not catalog copies
├── templates/                # report templates
├── fixtures/                 # vulnerable + hardened reference apps (synthetic)
├── tests/                    # unit, integration, e2e, contract, security regression
├── docs/                     # Zensical manual + architecture docs + ADRs
├── tools/                    # repository tooling (public-release check, ...)
├── packaging/                # LaunchAgent template, release scripts
└── .github/workflows/        # CI (least privilege, SHA-pinned)
```

Never committed: `~/Library/Application Support/SAFE/**` (state DB, config, logs),
`~/SecurityAssessments/**` (snapshots, evidence, reports), imported standards catalogs whose
licence or size makes vendoring inappropriate (cached under the state directory with provenance),
local configuration (`*.local.yaml`), authorization manifests for real targets.

## 8. Integration with the Developer Platform

- Conventions reused: uv/pinning/`exclude-newer`, CI hardening pattern, JUnit evidence upload,
  destructive-command rules, Zensical manual.
- Future (post-v1, MAY): `devkit` emits a SAFE target descriptor (`.safe/target.yaml`, data only)
  for generated apps; SAFE's profiles recognise web-core-template and native-ios-template layouts.
  The dependency stays one-way: SAFE reads descriptors; templates do not depend on SAFE.
- The Developer Platform manual links to the SAFE manual rather than duplicating it.
