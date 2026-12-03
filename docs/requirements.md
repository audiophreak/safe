# Requirements

Status: M0 baseline, 2026-12-01; M1 additions (BILL, INT) 2026-12-01 from owner decisions D3/D5;
targets/testing-policy amendment (TGT, CAP, POL, APR, AIDYN, UI-11…21, EVD-07…09) 2026-12-01 —
design only, see [targets-and-testing-policies.md](targets-and-testing-policies.md). Requirement IDs are stable and referenced by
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
| UI-11 | Assessment target selection: multiple authorized targets with roles and recorded identities | MUST |
| UI-12 | Runtime environment selection with replica-first recommendation and environment-difference preview | MUST |
| UI-13 | Testing capability selection showing applicability and the reason for every exclusion | MUST |
| UI-14 | Testing aggressiveness selection (P1–P5) with the risk statement and the effective ceiling | MUST |
| UI-15 | Model and reasoning (effort) selection per phase | MUST |
| UI-16 | Pending approval queue across assessments | MUST |
| UI-17 | Per-finding approve / report-only / deny controls showing the full approval request; typed confirmation for exploit validation | MUST |
| UI-18 | Authorized testing scope display (manifest, environment ceilings, P5 rules, expiry) | MUST |
| UI-19 | Exploit validation status per finding (validation state) | MUST |
| UI-20 | Audit trail of operator decisions (approvals, denials, policy and scope changes) | MUST |
| UI-21 | Clear, persistent production-testing restrictions whenever a production target is selected | MUST |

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
| AI-09 | Per-target AI disclosure policy (disabled by default; public code; authorized private code with who/when; redacted evidence only; retention requirement; prohibited data categories; path excludes) checked before any session is created | MUST (added M4, 2026-12-02) |
| AI-10 | A disclosure manifest records exactly what may be transmitted (chunks with hashes, exclusions, redactions, routes, estimate); owner approval is bound to its hash and re-checked before every request or export | MUST (added M4) |
| AI-11 | Manual user-operated workflow: structured request export and validated result import bound to session and bundle, refusing model substitution, duplicates and foreign results; provenance recorded as operator-declared | MUST (added M4) |
| AI-12 | Finding status assigned by engine rules only: every citation verified against transmitted material; states suspected, model-corroborated (an independent challenge model upheld it — model agreement is **not** evidence), source-supported (deterministic source evidence only), challenge-rejected and invalid-evidence; the evidence basis reports model corroboration, source evidence and runtime evidence separately; no "verified" status and no CVSS from AI output | MUST (added M4; refined M5 per owner instruction) |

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
| BILL-09 | A per-request ledger keeps SAFE's upper-bound estimate, provider-reported usage and verified billed amounts apart; requests without a recorded outcome stay charged at their upper bound; default additional metered authorization USD 0; per-assessment and monthly budgets and request limits | MUST (added M4, owner decision D3) |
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
| DYN-04 | Authorization manifest, isolated environment, synthetic data, egress allowlist, rate limits, resource limits, timeouts, controlled storage, cleanup, target validation. Isolation and synthetic data are mandatory for P3+ actions; P1/P2 actions on staging/production follow POL-06/POL-07 (amended 2026-12-01) | MUST |
| DYN-05 | Model output alone never confirms a finding; engine enforces tools and targets | MUST |
| DYN-06 | WAITING_FOR_APPROVAL when human authorization or a macOS permission is required (refined by APR-10: only when no other authorized work remains) | MUST |

### 3.6a Assessment targets (TGT)

| ID | Requirement | Level |
|---|---|---|
| TGT-01 | Target kinds: source repository, immutable Git commit/release, executable/artifact, container image, isolated replica of a deployed application, staging environment, explicitly authorized production environment, isolated native macOS application | MUST |
| TGT-02 | Record exact target identities: Git commits (and tag/release), artifact SHA-256 and code-signature facts, image manifest digests, runtime fingerprints, runtime configuration fingerprints | MUST |
| TGT-03 | One assessment may include several authorized targets with roles (source, build, runtime, reference) and correlate evidence across them with an explicit correlation basis | MUST |
| TGT-04 | Record environmental differences (code, artifact, configuration, flags, data, integrations, credentials, network, scale, platform/virtualization, time-dependent state) with impact, and rate each runtime finding's production applicability | MUST |
| TGT-05 | For deployed containerized applications prefer an isolated replica of the exact deployed release: digest-pinned images, synthetic data, disposable credentials, mocked external integrations, restricted network | MUST |
| TGT-06 | Native macOS applications: isolated test builds and, where appropriate, disposable macOS virtualization; record isolation level I0–I3; never equate process supervision or separate processes with security isolation | MUST |
| TGT-07 | Re-verify runtime target identity before runtime actions; block actions on mismatch | MUST |
| TGT-08 | Evidence and findings reference the target identities they derive from | MUST |
| TGT-09 | Runtime target identity is revalidated immediately before each runtime action, in the step that dispatches it (maximum staleness per action, default 30 s); a cached phase-level check never suffices (added 2026-12-02) | MUST |
| TGT-10 | When a replica or staging environment stands in for production, record an explicit configuration comparison per dimension with the source of each reference value or `unknown`; unknown or differing dimensions lower production applicability and are reported as limitations (added 2026-12-02) | MUST |

### 3.6b Testing capabilities (CAP)

| ID | Requirement | Level |
|---|---|---|
| CAP-01 | Operator-selectable disciplines: SAST, SCA, secrets detection, infrastructure/configuration analysis, container scanning, DAST, IAST (where supported), API security testing, fuzz testing, AI-assisted white-box review, AI-directed adversarial testing, controlled exploit validation, security regression testing | MUST |
| CAP-02 | Compute the effective plan as selection ∩ applicability ∩ policy ∩ environment ceiling ∩ authorization; show it before start | MUST |
| CAP-03 | Every selected but excluded capability is reported NOT TESTED with the excluding reason; never silently omitted or reported as passed | MUST |
| CAP-04 | Assessment depth is independent of capability selection, aggressiveness and authorization; depth never raises policy or widens scope | MUST |
| CAP-05 | IAST only on instrumented builds in isolated environments, never in production | MUST |

### 3.6c Testing aggressiveness policies (POL)

| ID | Requirement | Level |
|---|---|---|
| POL-01 | Five policies: P1 passive observation, P2 non-invasive verification, P3 active vulnerability discovery without additional exploit validation, P4 interactive exploit validation with operator approval, P5 autonomous exploit validation within explicitly pre-authorized bounded rules of engagement | MUST |
| POL-02 | Active discovery (P3) is never represented as passive or risk-free; the operator sees the risk statement of the selected level | MUST |
| POL-03 | Every runtime action carries a policy level; the engine refuses actions above the effective ceiling (selected policy ∩ environment ceiling ∩ manifest) | MUST |
| POL-04 | Environment ceilings enforced in code: staging ≤ P4; P5 only in disposable, digest-pinned environments; macOS I0/I1 ≤ P2, I2 ≤ P3, I3 ≤ P5 | MUST |
| POL-05 | Production testing requires a separate production authorization and defaults to P1 | MUST |
| POL-06 | Production testing is restricted to passive and non-invasive checks (≤ P2) in v1; production exploitation (P4/P5), active discovery (P3) and destructive testing are disabled in the initial release by a code constant | MUST |
| POL-07 | P1/P2 on staging/production: safe methods only, no attack payloads, no real user credentials, conservative rate limits, abort on error or rate-limit bursts | MUST |
| POL-08 | P5 pre-authorization specifies technique classes, targets, maximum actions, data constraints, time window and stop conditions; actions outside fall back to approval or denial | MUST |
| POL-09 | Destructive testing (data destruction outside disposable environments, denial of service, persistence, lateral movement) is not offered in v1 | MUST |

### 3.6d Exploit-validation approvals (APR)

| ID | Requirement | Level |
|---|---|---|
| APR-01 | Proposals for validation requiring authorization create a persistent approval request (survives restarts) | MUST |
| APR-02 | Request contents: finding id, existing evidence, preliminary severity and confidence, proposed procedure, target identity and environment, required permissions, expected effects, potential side effects, data modification expectations, resource limits, scope and expiry | MUST |
| APR-03 | Operator decisions: approve controlled validation, report without additional validation, deny, stop the assessment | MUST |
| APR-04 | Approval binds the exact action (canonical procedure hash), target snapshot/identity, environment, authorization manifest hash, policy and limits; recomputed before execution | MUST |
| APR-05 | Material changes to the proposed action void the approval and require renewed authorization | MUST |
| APR-06 | Approvals are single use by default, expire, and never transfer between assessments or targets | MUST |
| APR-07 | Only authenticated owner channels decide approvals; model, target and scanner output can never create, change or answer them | MUST |
| APR-08 | Declined or denied validation preserves the finding and its existing evidence | MUST |
| APR-09 | Every request, decision and execution is recorded in an append-only audit trail and the assessment manifest | MUST |
| APR-10 | Unrelated authorized work continues while individual findings await approval; the assessment waits only when nothing else is runnable; the operator can finish without pending validations | MUST |
| APR-11 | Expiry is enforced at execution time; the owner can revoke an approval until its execution completes (revocation before start prevents it; during execution stops it at the next checkpoint) (added 2026-12-02) | MUST |
| APR-12 | Replay prevention: single-use nonce and execution counter consumed atomically with the execution record; reuse after exhaustion, across assessments or run epochs, or with a different binding hash is refused and recorded as a security event (added 2026-12-02) | MUST |
| APR-13 | Single-action binding: an approval covers exactly one bound action and cannot be widened, re-targeted, split, batched or reused by another proposer (added 2026-12-02) | MUST |

### 3.6d-1 Network destination enforcement (NET) — added 2026-12-02

| ID | Requirement | Level |
|---|---|---|
| NET-01 | All runtime requests leave through the SAFE egress proxy; adapters and models open no direct connections | MUST |
| NET-02 | Redirects are never followed automatically; every redirect target is re-evaluated against the manifest as a new destination | MUST |
| NET-03 | DNS is resolved by the proxy and pinned per action; resolved addresses must be allowed for that host; changed resolutions are re-validated; loopback, link-local (incl. cloud metadata), multicast and unspecified addresses are refused unless named exactly in the manifest | MUST |
| NET-04 | Unexpected endpoint responses (certificate fingerprint change, version/build id mismatch, undeclared response class) stop the action and are recorded; retries re-check the approval binding | MUST |
| NET-05 | Scheme, host, port and method are all part of the destination; a different port or scheme is a different destination | MUST |

### 3.6d-2 Disposable environment lifecycle (ENV) — added 2026-12-02

| ID | Requirement | Level |
|---|---|---|
| ENV-01 | Cleanup inventory entries are written durably before each disposable resource is created | MUST |
| ENV-02 | A baseline snapshot is taken and recorded after provisioning and synthetic seeding | MUST |
| ENV-03 | Environments are reset to the baseline before validations requiring clean state and after state-modifying validations; resets are verified by fingerprint | MUST |
| ENV-04 | Startup recovery reconciles inventory entries of interrupted assessments, verifies resource identity and resumes or tears down; never touches unrecorded resources | MUST |
| ENV-05 | Terminal states destroy every inventory entry, verify absence and revoke disposable credentials; failures are reported with exact ids | MUST |

### 3.6d-3 Risk-proportional isolation (ISO) — added 2026-12-02

| ID | Requirement | Level |
|---|---|---|
| ISO-01 | Every planned operation carries an operation risk class (R0 inspect, R1 observe, R2 probe, R3 validate); the engine refuses operations below the minimum isolation for their class | MUST |
| ISO-02 | R0 operations (static analysis, binary inspection, code-signature verification, entitlement/Info.plist inspection, SBOM, secrets/IaC scanning) never require a VM or separate user; an operation that executes target code is never R0 | MUST |
| ISO-03 | Native macOS exploit validation (R3) requires a disposable macOS VM (I3); R2 requires ≥ I2; R1 requires ≥ I1 | MUST |

### 3.6e AI-directed dynamic testing (AIDYN)

| ID | Requirement | Level |
|---|---|---|
| AIDYN-01 | The selected high-reasoning model can propose adaptive runtime tests, interpret actual results, correlate runtime behaviour with source code and recommend further validation | MUST |
| AIDYN-02 | SAFE independently enforces every execution policy and authorization boundary for model proposals | MUST |
| AIDYN-03 | The model cannot expand its own permissions (manifest, policy, capabilities, ceilings, egress, budgets, tools, approvals); escalation attempts are denied and recorded as security events | MUST |
| AIDYN-04 | Model interpretation never confirms a finding; runtime confirmation follows engine evidence rules | MUST |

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
| TOOL-04 | **Git-history secret scanning** for repository targets (every reachable commit, including secrets later removed), contained so that no repository hook, configuration or filter is executed; required before the first operational assessment of a Git target | MUST before operational assessments (retained by owner instruction, M4) |
| TOOL-05 | **Container and infrastructure vulnerability coverage**: OS-package vulnerability matching for container images and misconfiguration rules for infrastructure-as-code (Terraform, Kubernetes manifests, Dockerfiles, compose); required before the first operational assessment of a container image or infrastructure-bearing target | MUST before operational assessments (retained by owner instruction, M4) |
| EVD-01 | Normalized findings schema (fields in [evidence-and-data-model.md](evidence-and-data-model.md)) | MUST |
| EVD-02 | Verification status taxonomy (8 states) | MUST |
| EVD-03 | Assessment manifest | MUST |
| EVD-04 | Evidence hashing, provenance, normalization, deduplication, traceability | MUST |
| EVD-05 | ASVS requirement-level PASS / FAIL / NOT APPLICABLE / NOT TESTED / PARTIALLY VERIFIED | MUST |
| EVD-06 | Never claim compliance from absence of findings | MUST |
| EVD-07 | Distinguish source-confirmed, runtime-confirmed, suspected and awaiting-validation findings | MUST |
| EVD-08 | Findings carry a validation state independent of the verification status | MUST |
| EVD-09 | Runtime findings carry production applicability and the environment differences that determined it | MUST |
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
- Testing of third-party services. Production systems: only separately authorized passive and
  non-invasive checks (POL-05/06); production exploitation and destructive testing are excluded
  from v1 (amended 2026-12-01).
- Destructive, denial-of-service and load testing.
- Representing any result as a certification or compliance attestation.
