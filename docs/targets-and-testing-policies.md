# Assessment targets, testing capabilities, aggressiveness policies and exploit authorization

Status: **design (owner requirements amendment, 2026-12-01; accepted 2026-12-02; extended
2026-12-02 with §2.6, §2.7, §4.4, §5.6).** No runtime behaviour in this document is implemented.
The schemas (Pydantic models + JSON Schemas) are implemented in M2 (`safe_framework.schemas`);
operational capabilities arrive in M3–M7 and are validated in M8 (see §10). Decisions: ADR-0017 (targets), ADR-0018 (capabilities and policies), ADR-0019
(approvals). Requirements: TGT, CAP, POL, APR, AIDYN, UI-11…21, EVD-07…09 in
[requirements.md](requirements.md).

## 1. Four independent axes

An assessment is configured along four axes that never imply one another:

| Axis | Question it answers | Values | Set by |
|---|---|---|---|
| **Depth** | How thorough is the analysis? | quick · standard · deep | operator |
| **Capabilities** | Which testing disciplines run? | SAST, SCA, … (§3) | operator |
| **Aggressiveness policy** | How invasive may interaction with a *running* target be? | P1 … P5 (§4) | operator, capped by the environment and the authorization |
| **Authorization** | What may be touched at all, where, until when? | authorization manifest + approvals | owner, recorded and hashed |

The **effective permission** for every action is the intersection: the action's capability must
be selected, its policy level ≤ the selected policy ≤ the environment ceiling ≤ the manifest
ceiling, and the action must lie inside the manifest scope (and, for P4, carry a matching approval).
Deep depth never raises the policy; a high policy never widens the manifest; a manifest never
selects capabilities. Anything excluded by an axis is reported as **NOT TESTED** with the reason —
never silently omitted and never reported as passed.

## 2. Assessment targets

### 2.1 Target kinds

| Kind | Identity recorded (immutable where possible) | Typical use |
|---|---|---|
| `source_repository` | registered path, device/inode, commit at snapshot, tree hash, snapshot manifest hash | static analysis of a working repository (M1 today) |
| `git_revision` | commit SHA (40/64 hex), tag/release name, tag object and signature status if any, snapshot hash | assessing an exact commit or release |
| `artifact` | SHA-256 of each file, file type, version metadata, code signature (macOS: Team ID, cdhash, entitlements hash; notarization status), provenance attestation reference if verified | executables, packages, app bundles, archives |
| `container_image` | registry reference **and** manifest digest (`sha256:…`), platform, config digest, SBOM digest, build provenance if verified | image scanning; source for replicas |
| `isolated_replica` | image digest(s) of the deployed release, deployment manifest hash, runtime configuration fingerprint, data set id (synthetic), network policy id | runtime testing of a deployed containerized release without touching the deployment |
| `staging_environment` | base URLs, resolved addresses at test time, TLS certificate fingerprint, version endpoint/build id, owner attestation of non-production status | runtime testing of an operator-owned staging deployment |
| `production_environment` | base URLs, resolved addresses, certificate fingerprint, version/build id, **separate production authorization** | passive / non-invasive verification only (§4.3) |
| `macos_app_isolated` | app bundle digest, code signature facts, build commit, isolation level I0–I3 (§2.5), VM image digest when virtualized | native macOS application testing |

Every target identity is recorded in `target_identities` (§6). A runtime target identity is
re-verified **immediately before each runtime action** — in the same engine step that dispatches
the action, never from a cached phase-level check (fingerprint check: version endpoint/build id,
certificate, bundle digest, image digest of the running container). A mismatch, or a verification
older than the action's maximum staleness (default 30 s), blocks the action and raises a
`target_identity_changed` event (requirement TGT-07, TGT-09).

**Replica–production comparison.** When a replica or staging environment stands in for production,
SAFE records an explicit comparison of the two configurations along the §2.3 dimensions, stating for
each dimension how the reference value was obtained (deployment manifest, registry, version
endpoint, operator declaration) or that it is `unknown`. Unknown or differing dimensions lower the
production applicability of affected findings and are listed as limitations in reports
(requirement TGT-10).

### 2.2 Multi-target assessments and correlation

One assessment may include several authorized targets, each with a **role**: `source` (the code
of record), `build` (artifact/image built from the source), `runtime` (replica, staging,
production, macOS test build) and `reference` (e.g. the deployed release used to verify a replica).
Evidence always names the target identity it came from. Correlation records link evidence across
targets with an explicit **basis**:

| Basis | Strength | Example |
|---|---|---|
| `provenance_verified` | strong | image digest's verified build provenance names the source commit |
| `digest_equal` | strong | replica runs exactly the deployed image digest |
| `version_match` | medium | runtime version endpoint reports the commit/tag |
| `declared` | weak | operator states the deployment runs tag X (recorded as an assumption) |

Findings correlated only on weak bases say so in reports.

### 2.3 Environment differences

For every runtime target SAFE records **environmental differences** against the reference
(normally production or the declared deployment) along fixed dimensions: code version, artifact
digest, configuration (hash of redacted config; differing keys listed by name only), feature flags,
data (synthetic / masked / production), external integrations (live / mocked / disabled),
credentials (disposable / shared), network exposure and egress, scale and resources, platform/OS
and virtualization, time-dependent state. Each difference carries an **impact assessment**
(`none`, `may_affect_findings`, `invalidates_class`) and the finding classes it may affect.

Each finding derived from runtime evidence gets a **production applicability** rating:
`applies_as_tested` (tested on production or a digest-identical replica with no relevant
difference), `likely_applies`, `uncertain` (relevant differences exist), `not_applicable_to_production`
(e.g. caused by a mocked integration). Reports list the differences that determined the rating.

### 2.4 Containerized deployed applications: replica first

For a deployed containerized application SAFE recommends — and the console pre-selects — an
**isolated replica of the exact deployed release**:

- images pulled **by digest** equal to the deployed digests (verified from the deployment manifest
  or registry, recorded as `digest_equal` correlation);
- synthetic data sets (never copies of production data), disposable credentials generated for the
  replica and destroyed at cleanup;
- external integrations mocked (recorded responses or stub services) and recorded as differences;
- containers on an internal network; egress only through the SAFE egress proxy allowlist;
- resource limits, labels `safe.assessment=<id>`, recorded cleanup inventory.

Testing staging or production is chosen explicitly and separately authorized (§4.3).

### 2.5 Native macOS applications: isolation levels

Process supervision and running a test build as a separate process are **not security
isolation**: same-user processes share the user's files, Keychain access decisions, TCC grants,
launchd domain, network and pasteboard. SAFE records an isolation level for every macOS runtime
target and caps the policy accordingly (levels I0–I3; not to be confused with milestones):

| Level | Mechanism | Protects against | Policy ceiling |
|---|---|---|---|
| I0 none | test build in the owner's session | nothing (accidental interference only by convention) | P2 |
| I1 sandboxed HOME | separate `HOME`, no launchd registration, SAFE-owned process groups | accidental writes to the owner's real state files | P2 |
| I2 separate user account | dedicated local macOS user | other-user file access; not kernel/TCC-wide effects | P3 |
| I3 disposable VM | macOS guest on Apple Virtualization (e.g. a disposable cloned image; subject to Apple's licence terms), snapshot reset after the assessment | host compromise and persistent side effects within the guest boundary | P5 |

Exploit validation (P4/P5) against native apps requires I3. Levels are reported in findings and
manifests; "isolated" is never used for I0/I1 in reports.

### 2.6 Isolation proportional to operation risk

The isolation an operation needs follows from what the operation does to the target, not from the
target kind. Every planned operation carries an **operation risk class**; the engine refuses to run
it below the minimum isolation for its class (requirement ISO-01…03):

| Risk class | Operations (examples) | Executes target code? | Minimum isolation (macOS) | Minimum environment (server-side) |
|---|---|---|---|---|
| `R0_inspect` | static analysis, binary inspection (Mach-O headers, linked libraries, strings), code-signature verification, entitlement and Info.plist inspection, notarization-ticket check, SBOM generation, secrets/IaC scanning | no (read-only, from a snapshot or a copied artifact) | **none** — no VM, no separate user | none (no running target) |
| `R1_observe` | launching a test build to observe behaviour; P1/P2 requests | yes, non-invasively | I1 (sandboxed `HOME`) | replica, staging or production (production only P1/P2) |
| `R2_probe` | P3 active discovery, fuzzing, IAST, adversarial probing | yes, with crafted input | I2 (separate user) | replica or staging |
| `R3_validate` | P4/P5 exploit validation | yes, with exploit procedures | **I3 disposable VM** | replica (P4/P5) or staging (P4 only) |

`R0_inspect` operations are never forced into a VM: they do not execute the target, they read a
SAFE-owned copy with `O_NOFOLLOW` containment, and requiring virtualization for them would add
cost without reducing risk. A tool that *would* execute target code (for example a build step or a
dynamic loader probe) is not `R0`, whatever its name. Disposable macOS VM isolation (I3) is
retained, unchanged, for native exploit validation.

### 2.7 Disposable environment lifecycle

Disposable environments (replicas and I3 VMs) follow a recorded lifecycle (requirement ENV-01…05):

1. **Provision** — the cleanup inventory entry (container/network/volume/VM/user ids, labels
   `safe.assessment=<id>`) is written durably **before** each resource is created, so a crash
   cannot leave an unrecorded resource.
2. **Baseline snapshot** — after provisioning and seeding synthetic data, a baseline snapshot is
   taken (VM snapshot, container image + volume snapshot) and its identity recorded.
3. **Reset** — before each validation that the procedure marks `requires_clean_state`, and after
   any validation that modified state, the environment is reset to the baseline; the reset is
   verified by re-checking the runtime fingerprint against the baseline.
4. **Recovery** — on startup, the reconciler lists inventory entries of interrupted assessments,
   verifies each resource's identity (labels + ids) and either resumes from the baseline or tears
   it down; it never touches resources it did not record.
5. **Cleanup and verification** — at a terminal state every inventory entry is destroyed and its
   absence verified; disposable credentials are revoked. Anything that cannot be removed is
   reported as a cleanup failure with exact ids (never silently left behind).

## 3. Testing capabilities

| Capability | Interacts with a running target? | Target kinds | Minimum policy | Milestone |
|---|---|---|---|---|
| SAST | no (snapshot) | repository, revision | — (static) | M3 |
| SCA (+ SBOM) | no | repository, revision, artifact, image | — | M3 |
| Secrets detection | no | repository, revision, artifact, image | — | M3 |
| Infrastructure & configuration analysis | no (files, manifests, plists, workflows) | repository, revision, artifact, image | — | M3 |
| Container scanning | no (image layers) | image, replica | — | M3 |
| AI-assisted white-box review | no | repository, revision | — (needs AI data policy) | M4 |
| DAST (passive) | observes | replica, staging, production, macOS | P1 | M5 |
| DAST (active rules) | yes | replica, staging | P3 | M5 |
| API security testing | yes | replica, staging, production (P2 checks only) | P2 (conformance) / P3 (negative) | M5 |
| IAST (where supported) | instrumented runtime | replica, macOS I2/I3 test build | P2 + instrumented build; never production | M5 |
| Fuzz testing | yes | replica, macOS ≥ I2, artifact harnesses | P3 | M5 |
| AI-directed adversarial testing | yes | replica, staging, macOS | P3 (discovery); P4/P5 for validation | M5 |
| Controlled exploit validation | yes | replica, staging (P4 only), macOS I3 | P4 / P5 | M5 |
| Security regression testing | yes (test build) | replica, macOS test build, repository tests | P2 | M5/M7 |

Static capabilities do not touch running systems and are governed by target registration and the
AI data policy, not by aggressiveness levels. The operator selects capabilities individually;
SAFE computes the **effective plan** (selected ∩ applicable to the targets ∩ permitted by policy,
environment ceiling and manifest) and shows every excluded capability with its reason before start.

## 4. Testing aggressiveness policies

### 4.1 Levels

| Level | Name | Permitted interaction | Not permitted | Risk statement shown to the operator |
|---|---|---|---|---|
| P1 | Passive observation | Observe traffic and state produced by normal use; fetch documented, public, idempotent resources a normal client fetches; read response metadata (headers, TLS, cookies) | Crafted payloads, state-changing requests, authentication attempts beyond provided test identities, probing undocumented paths | Minimal, not zero: even ordinary requests consume resources and appear in logs |
| P2 | Non-invasive verification | Well-formed, read-only (safe-method) requests to verify specific conditions: security headers, TLS, auth required on endpoints, CORS with benign origins, version disclosure, schema conformance, permission checks with test identities | Attack payloads, malformed input, fuzzing, brute force, writes | Low; requests are deliberate and may trigger monitoring/alerting |
| P3 | Active vulnerability discovery | Probing payloads (injection markers, malformed/boundary input, fuzzing, active scanner rules, authorization tests across test identities) to detect a vulnerability signal | Additional exploitation after a signal: data extraction, chaining, privilege use, persistence, destructive operations | **Not passive and not risk-free**: probes can themselves trigger the vulnerable behaviour (errors, crashes, data corruption, resource exhaustion, account lockouts) |
| P4 | Interactive exploit validation | P3 plus bounded exploit-validation procedures, **each** executed only after an operator approval bound to that exact action (§5) | Any unapproved validation; anything outside the approval's bounds | High; side effects are declared per request |
| P5 | Autonomous exploit validation | P4 procedure classes executed without per-action approval **only** inside rules of engagement pre-authorized in the manifest (technique classes, targets, max actions, data constraints, time window, stop conditions) | Anything outside the pre-authorized bounds — such actions fall back to an approval request or are denied | High; bounded by the pre-authorization |

Destructive actions (deleting/corrupting non-test data, denial of service, persistence,
lateral movement) are not offered at any level in v1. Load or availability testing is a v1 non-goal.

### 4.2 Environment ceilings (enforced in code)

| Environment | Default | Ceiling with authorization | Notes |
|---|---|---|---|
| Isolated replica / disposable VM (macOS I3) | P2 | P5 | P5 requires a disposable, digest-pinned environment with synthetic data |
| macOS I2 separate user | P2 | P3 | |
| macOS I0/I1 | P1 | P2 | not security isolation |
| Staging (operator-owned) | P1 | P4 | P5 not available in v1 (shared state with other users/data is possible) |
| Production | P1 | **P2** (separate production authorization) | Production exploitation (P4/P5), active discovery (P3) and destructive testing are **disabled in v1** by a code constant, not configuration |

### 4.3 Production testing

Requires a **production authorization** distinct from the ordinary manifest: named URLs/hosts,
owner attestation of authority over the production system, time window, maximum request rate
(default 1 req/s), allowed check list (P1/P2 only), contact/abort procedure, and exclusion of
authentication with real user accounts. SAFE uses no real user credentials, never writes, never
sends attack payloads, and stops on any 5xx burst or rate-limit response.

### 4.4 Network destination enforcement

Every runtime request leaves through the SAFE egress proxy; adapters and models never open their
own connections (requirement NET-01…05). For each request the engine checks the **destination at
every hop**, not only the first URL:

- **Redirects** are never followed automatically. Each `3xx` `Location` is parsed, normalized and
  re-evaluated against the manifest as a new destination; a redirect outside scope ends the action
  with `destination_out_of_scope` (recorded, not followed).
- **DNS** is resolved by the proxy, once per action, and the resolved addresses are pinned for the
  action. Each address must lie in the manifest's allowed addresses/CIDRs for that host. A later
  resolution that differs (DNS rebinding, failover) is re-validated before use; addresses in
  loopback, link-local (including cloud metadata `169.254.169.254`), multicast or unspecified ranges
  are refused unless the manifest names that exact address for that target.
- **Unexpected endpoint responses** — a changed TLS certificate fingerprint, a version/build id
  different from the recorded target identity, an unexpected server identity, or a response class the
  procedure did not declare — stop the action and raise `target_identity_changed` or
  `unexpected_endpoint_response`; the approval binding (§5.3) is re-checked before any retry.
- Ports, schemes and HTTP methods are part of the destination; a different port or scheme on the
  same host is a different destination.

## 5. Interactive approval workflow

### 5.1 Approval request

Created by the engine when a scanner adapter or the AI model *proposes* an action that requires
authorization the assessment does not yet hold (typically P4 validation, or a P5-class action
outside the pre-authorized bounds). The request is persisted (survives restarts) and contains:

| Field | Content |
|---|---|
| `approval_id`, `assessment_id`, `finding_id` | identifiers |
| `evidence_ids[]` | existing evidence supporting the finding |
| `preliminary_severity`, `confidence` | from the finding (with rationale) |
| `procedure` | canonical action specification (adapter, operation, parameters, payload class, steps) and its SHA-256 |
| `target` | target identity id + immutable identity (snapshot hash / artifact digest / image digest / fingerprint) and environment class |
| `required_permissions` | capability, policy level, identities used, network destinations |
| `expected_effects`, `potential_side_effects` | declared by the proposer, reviewed by engine rules (e.g. method/route classification) |
| `data_modification` | `none` · `test_data_only` · `creates_records` · `modifies_records` (production: only `none` is ever allowed) |
| `resource_limits` | max requests, rate, duration, payload size, CPU/memory for local procedures |
| `scope_and_expiry` | max executions (default 1), expiry (default 1 h), what the approval does not cover |
| `manifest_sha256`, `policy`, `proposer` | binding context; proposer = adapter id/version or model session id + requested/effective model |

### 5.2 Operator decisions

| Decision | Effect |
|---|---|
| **Approve controlled validation** | Request → APPROVED; the engine executes exactly the bound action within its limits; result recorded as evidence |
| **Report without additional validation** | Request → DECLINED_REPORT_ONLY; the finding keeps its status and evidence and is reported as "validation declined by operator" |
| **Deny** | Request → DENIED; the action class for that finding is not proposed again in this assessment; finding kept with existing evidence |
| **Stop assessment** | Normal graceful stop; all pending requests → CANCELLED |

Approvals are made only by the owner through authenticated channels (console session with CSRF
and an explicit confirmation step, or a CLI TTY confirmation). Model output, target content and
scanner output can never create, modify or answer an approval.

### 5.3 Binding and renewal

An approval authorizes the tuple *(procedure SHA-256, target immutable identity, environment,
manifest SHA-256, policy, limits)*. Immediately before execution the engine recomputes the tuple;
any difference is a **material change** and voids the approval (state SUPERSEDED) and creates a
new request. Material changes include: different adapter/operation, endpoint or target, payload
class or parameters outside declared ranges, higher limits, different identity, different data
modification class, changed target fingerprint or snapshot, changed manifest. Approvals are single
use by default, expire, and never transfer between assessments.

### 5.6 Expiry, revocation and replay prevention

- **Expiry** is checked at execution time, not only at decision time: an approval whose `expires_at`
  has passed when execution would start moves to `EXPIRED` and its action does not run.
- **Revocation:** the owner can revoke an approved request at any time before its execution
  completes (`REVOKED`); a revocation received before execution starts prevents it, one received
  during execution stops the action at the next engine checkpoint. Revocation is an owner decision
  (same authenticated channels as approval) and is append-only in the audit trail.
- **Replay prevention:** each approval carries a random single-use nonce and a `max_executions`
  counter (default 1). Starting an execution consumes one use atomically in the same database
  transaction (`BEGIN IMMEDIATE`) that records the execution with the recomputed binding hash; a
  second start with the same nonce, after exhaustion, after a run-epoch change, in another
  assessment, or with a different binding hash is refused and recorded as
  `security_event: approval_replay_refused`.
- **Single-action binding:** an approval covers exactly one bound action (§5.3). It cannot be
  widened, re-targeted, split, batched with other actions or reused by a different proposer.

### 5.4 Finding confirmation and validation state

The existing verification status (`CONFIRMED_SOURCE`, `CONFIRMED_RUNTIME`, `SUSPECTED`, …) is kept
and a separate **validation state** is added:

`NOT_REQUESTED → AWAITING_APPROVAL → APPROVED → VALIDATING → (VALIDATED | REFUTED | INCONCLUSIVE)`,
plus `DECLINED_REPORT_ONLY`, `DENIED`, `EXPIRED`, `SUPERSEDED`, `CANCELLED`.

Reports and the console distinguish **source-confirmed**, **runtime-confirmed**, **suspected** and
**awaiting validation** findings. A finding moves to `CONFIRMED_RUNTIME` only through engine
evidence rules (dynamic-testing-architecture §4), never because validation was approved or because
a model says so. Declining or denying validation never deletes or downgrades existing evidence.

### 5.5 Work continues while approvals are pending

A pending approval blocks only the work units that depend on it (`BLOCKED_APPROVAL`). Other
authorized work continues and the assessment stays `RUNNING`. The assessment enters
`WAITING_FOR_APPROVAL` only when all remaining work is blocked on approvals; the operator may then
decide, or choose **finish without pending validations** (pending requests → EXPIRED; findings
reported as awaiting validation; outcome `COMPLETED_WITH_LIMITATIONS`).

## 6. Data model additions (logical; schemas in M2)

```mermaid
erDiagram
    ASSESSMENT ||--o{ ASSESSMENT_TARGET : includes
    ASSESSMENT_TARGET }o--|| TARGET_IDENTITY : "refers to"
    TARGET_IDENTITY ||--o{ RUNTIME_ENVIRONMENT : "deployed in"
    RUNTIME_ENVIRONMENT ||--o{ ENVIRONMENT_DIFFERENCE : "differs by"
    ASSESSMENT ||--|| TESTING_CONFIGURATION : "configured with"
    TESTING_CONFIGURATION ||--o{ CAPABILITY_SELECTION : selects
    ASSESSMENT ||--o{ AUTHORIZATION_MANIFEST : "authorized by"
    AUTHORIZATION_MANIFEST ||--o| PRODUCTION_AUTHORIZATION : "may include"
    AUTHORIZATION_MANIFEST ||--o{ PREAUTHORIZED_RULE : "P5 bounds"
    FINDING ||--o{ APPROVAL_REQUEST : "validation proposed"
    APPROVAL_REQUEST ||--o{ APPROVAL_DECISION : "decided by"
    APPROVAL_REQUEST ||--o| VALIDATION_EXECUTION : "executes"
    VALIDATION_EXECUTION ||--o{ EVIDENCE : produces
    EVIDENCE }o--|| TARGET_IDENTITY : "observed on"
    FINDING ||--o{ CORRELATION : "links evidence across targets"
```

Key fields (in addition to [evidence-and-data-model.md](evidence-and-data-model.md)):

- `target_identities`: id, kind, display name, locator (path/URL/image reference — never secrets),
  immutable identity fields per kind (§2.1), ownership attestation, data classification,
  environment class, isolation level (macOS), recorded_at, verification method.
- `assessment_targets`: assessment id, target identity id, role (source/build/runtime/reference).
- `runtime_environments`: id, target identity id, class (replica/staging/production/macOS level),
  configuration fingerprint, network policy, data set id, integrations (live/mocked/disabled),
  credentials kind (disposable/shared), created/destroyed timestamps, cleanup inventory ref.
- `environment_differences`: environment id, dimension, reference value hash/summary, assessed value
  hash/summary, impact, affected finding classes.
- `testing_configuration`: depth, policy level, effective ceiling and its source
  (environment/manifest), selected capabilities, effective plan with exclusion reasons.
- `authorization_manifests` v2: adds environments, policy ceiling per environment, production
  authorization block, P5 pre-authorized rules (technique classes, targets, limits, stop
  conditions, window), approval defaults (expiry, max executions).
- `approval_requests` (fields §5.1, state), `approval_decisions` (decision, actor channel, session id
  hash, typed confirmation flag, note, timestamp; append-only), `validation_executions` (approval id,
  bound tuple hash recomputed at execution, start/end, outcome, evidence ids, limits observed).
- `correlations`: finding id, evidence ids per target, basis (§2.2), confidence.
- `findings`: add `validation_state`, `target_identity_ids[]`, `production_applicability`,
  `environment_difference_ids[]`.

Every decision and approval state change is appended to the event log (audit trail) and is
included in the assessment manifest.

## 7. AI-directed dynamic testing

The selected high-reasoning model may propose adaptive runtime tests, interpret actual results,
correlate runtime behaviour with source locations and recommend further validation — always as
structured **proposals** (ADR-0012). SAFE independently enforces:

- the proposal's capability is selected; its policy level ≤ effective ceiling; its targets and
  destinations are inside the manifest; budgets and rate limits hold;
- actions above the current authority become approval requests (P4) or are denied; P5 actions run
  only inside pre-authorized rules;
- the model has no tool or channel to change the manifest, policy, capability selection, environment
  ceiling, egress allowlist, budgets, approvals or its own tools. Proposals that ask for broader
  permissions are denied and recorded as `security_event: permission_escalation_attempt`;
  repeated attempts stop the phase;
- model interpretations are stored as narrative; runtime confirmation follows engine evidence rules.

## 8. Console additions (M6)

Assessment target selection (multi-target with roles and identities); runtime environment
selection with replica recommendation and difference preview; capability selection with
applicability and exclusion reasons; aggressiveness selection with the risk statement and the
effective ceiling; model and reasoning selection per phase; pending approval queue; per-finding
approve / report-only / deny controls with the full request (§5.1) and typed confirmation for P4;
authorized scope display (manifest, environment ceilings, P5 rules, expiry countdown); exploit
validation status per finding; audit trail of operator decisions; persistent banner for production
targets stating the v1 restrictions (P1/P2 only, no exploitation, no destructive testing).

## 9. What M1 does today

M1 registers only `source_repository` targets, validates manifests whose dynamic targets must be
loopback/private/test hosts, has no runtime testing, no approval requests and no policy levels.
These remain accurate limitations until the milestones in §10.

## 10. Milestone allocation

| Milestone | Deliverables for this amendment |
|---|---|
| M2 | Pydantic models + JSON Schemas: target identities (all kinds), assessment targets, runtime environments, environment differences, testing configuration, capability catalogue, policy levels and ceilings, manifest v2 (incl. production authorization and P5 rules), approval request/decision (incl. revocation, nonce, single-use counter), validation state, correlation, operation risk classes and minimum isolation, destination policy, environment lifecycle/cleanup inventory, replica–production comparison; schema tests. No execution. |
| M3 | `git_revision`, `artifact`, `container_image` targets with digest verification; static capabilities (SAST, SCA, secrets, IaC/config, container scanning); capability selection and effective-plan reporting; NOT TESTED reasons |
| M4 | AI white-box review; model proposal schema for runtime tests and validation (recorded, not executed); permission-escalation detection |
| M5 | Runtime environments (replica, staging, production P1/P2, macOS isolation levels and disposable VM); disposable environment snapshot/reset/recovery/cleanup (§2.7); egress proxy with per-hop destination enforcement (§4.4); DAST/API/IAST/fuzz/adversarial adapters; policy enforcement and ceilings; risk-proportional isolation (§2.6); approval workflow, binding, expiry, revocation and replay prevention (§5.6); identity revalidation immediately before execution; bounded exploit validation (P4, P5 in disposable environments); environment differences, replica–production comparison and production applicability |
| M6 | Console features in §8 |
| M7 | Reporting of confirmation classes, validation states, production applicability and differences; audit-trail export; gate rules for findings awaiting validation |
| M8 | Validation campaigns: policy/ceiling enforcement, approval binding, expiry, revocation and replay attacks, redirect/DNS-rebinding/unexpected-endpoint suites, environment reset/recovery/cleanup fault injection, isolation-class enforcement, AI permission-escalation suite, production restriction tests, replica fidelity checks |
