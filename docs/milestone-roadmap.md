# Milestone roadmap

Each milestone ends at an owner acceptance gate. No milestone starts without recorded owner
approval in `PROJECT-STATUS.md`. Acceptance test IDs refer to [acceptance-criteria.md](acceptance-criteria.md).

```mermaid
flowchart LR
    M0[M0 Architecture] --> M1[M1 Core engine]
    M1 --> M2[M2 Standards]
    M1 --> M3[M3 Scanners]
    M1 --> M6a["M6 foundation<br/>(status/monitor UI)"]
    M2 --> M4[M4 AI engine]
    M3 --> M4
    M4 --> M5[M5 Dynamic]
    M3 --> M7[M7 Reporting & gates]
    M4 --> M7
    M5 --> M6[M6 Web console]
    M6a --> M6
    M7 --> M8[M8 Validation]
    M6 --> M8
    M8 --> M9[M9 Docs & v1.0.0]
    M9 --> M11["M11 Framework completion<br/>(v1.1.0, closed)"]
    M11 --> SRP["Standalone readiness program<br/>(issue #5; v1.2.0, closed)"]
    M9 -.-> M10["M10 Claude Status<br/>(suspended)"]
    M9 -.-> M12["M12 Target B<br/>(deferred)"]
```

**Scope correction (owner, 2026-12-06).** The objective is a finished, reusable, standalone framework. v1.0.0 is
the baseline, not the end of development.

- Operational assessments of real applications are not prerequisites for completion.
- M10 is suspended indefinitely and M12 deferred indefinitely. Neither resumes without a new, explicit owner
  authorization.
- Completion is M11, defined in [framework-completion-plan.md](framework-completion-plan.md), and is validated only
  with synthetic fixtures, purpose-built test applications and isolated environments.

**Status (2026-12-07): M11 closed; SAFE v1.1.0 published and verified.** SAFE is complete within its accepted scope
and in **maintenance only**. No further milestone, feature campaign or application assessment is planned or
authorized; M10 stays suspended and M12 deferred indefinitely.

## M0 — Architecture and requirements (this milestone)

- **Deliverables:** repository skeleton, governance files, all `docs/*.md`, ADRs, public-release
  check tool, local Git repository.
- **Acceptance:** AC-M0-01…06.

## M1 — Core assessment engine

*Status 2026-12-01: implemented and locally validated; at the M1 acceptance gate (see PROJECT-STATUS.md).*

- **Scope:** Python package skeleton (uv, pinned deps, ruff, mypy, pytest); configuration loading
  (YAML → Pydantic); SQLite store + migrations; assessment/phase/worker state machines; event log;
  idempotent create/start; runner process with process-group supervision, PID+start-time
  validation, heartbeats, graceful/force stop, reconciliation, checkpoint/resume; policy layer
  skeleton (path containment, target registry); CLI: `doctor`, `init`, `target`, `assess`
  (with fake phases), `status`, `stop`, `resume`, `logs`, `serve`, `shutdown`, `open`; FastAPI
  service with the full security gateway and SSE; minimal static console page for status
  (foundation of M6); CI workflow (ubuntu) + macOS job definition.
- **Dependencies:** M0 accepted; owner decisions D1, D2.
- **Tests:** state machine, concurrency, supervision, PID reuse, crash recovery, checkpoint/resume,
  API gateway authorization, CLI exit codes.
- **Acceptance:** AC-M1-01…10.

## M2 — Security standards engine

- **Scope:** catalog descriptors; importers for ASVS 5.0.0 (official CSV/JSON), CWE (XML), CWE
  Top 25 2025, CVSS 4.0 calculator (deterministic, tested against FIRST examples), OWASP Top 10
  2025 / API Top 10 2023 category lists, WSTG v4.2 IDs, MASVS v2.1.0; applicability engine;
  coverage matrix; mapping store; reproducibility of pinned versions.
- **Amendment (2026-12-01):** schemas for target identities, runtime environments, environment
  differences, testing configuration (capabilities, policies, ceilings), authorization manifest v2,
  approval requests/decisions, validation states and correlations
  ([targets-and-testing-policies.md](targets-and-testing-policies.md) §6, §10). Schemas only — no
  scanners, providers, exploit execution, dynamic adapters or console.
- **Additions (2026-12-02):** schemas for approval revocation/nonce/execution counter, destination
  policy, disposable environment lifecycle and cleanup inventory, operation risk classes with minimum
  isolation, replica–production comparison.
- **Acceptance:** AC-M2-01…06, plus AC-M2-07/08 for the amendment, AC-M2-09 for the 2026-12-02 additions and AC-M2-10 for the 2026-12-02 requirements reconciliation (docs/m2-requirements-reconciliation.md).

## M3 — Deterministic scanner integration

- **Scope:** adapter contract + contract test kit; adapters: Gitleaks, OSV-Scanner, Semgrep (+
  SAFE rule packs for P0 profiles), Syft, ShellCheck, platform macOS inspection (codesign, spctl,
  plutil, launchd plist), Trivy, zizmor, Bandit, pip-audit, npm audit (consent); SARIF import;
  normalization + dedupe; Quick depth end-to-end on fixtures. Tool installation remains an owner
  action (`packaging/Brewfile.scanners`).
- **Amendment:** revision/artifact/container-image targets with digests; capability selection and
  NOT TESTED reasons for static disciplines.
- **Acceptance:** AC-M3-01…06, AC-M3-07…09, AC-M3-10/11 (added 2026-12-02).
- **As implemented (2026-12-02):** see [m3-implementation.md](m3-implementation.md) §5 for the evaluated and deferred tools (Trivy, zizmor, pip-audit, npm audit, CodeQL, Xcode analyzer); tools are installed by `safe tools install` from pinned official sources, not a Brewfile.

## M4 — AI assessment engine

- **Scope:** model adapter contract; fake adapter; Claude Code CLI adapter (stream-json, safe
  mode, tool restriction, JSON Schema output, session/resume, cancel, model verification, spend
  classes and budget ledger); API-key adapter (opt-in, Keychain); AI view builder (scope,
  exclusion, redaction); prompts v1 for architecture discovery, threat modeling, white-box
  review, challenge pass, remediation verification; ledger; Standard depth end-to-end.
- **Dependencies:** owner decision D3 (plan/spend) before any real-model contract test.
- **Amendment:** model proposals for runtime tests and validation (schema-validated, recorded, not
  executed); permission-escalation detection.
- **Acceptance:** AC-M4-01…08, AC-M4-09/10, AC-M4-11…15 (added at M4).
- **Status (2026-12-02):** implemented; at the acceptance gate. Real inference disabled; AC-M4-01 partial and AC-M4-08 not measured (see m4-implementation.md).

## M5 — AI-directed dynamic assessment engine

- **Scope:** authorization manifest + approval flow; policy enforcement point; egress proxy;
  rate limiting; adapters `http`, `openapi`, `api-contract`, `browser` (Playwright), `zap`,
  `process`, `fs-observe`, `proc-observe`, `ipc-observe`, `regression`; `macos-app` (AX) behind
  permission checks; hypothesis/action loop; runtime evidence rules; cleanup inventory.
- **Amendment:** runtime environments (isolated replica, staging, production P1/P2, macOS isolation
  levels and disposable VMs), policies P1–P5 with environment ceilings, approval workflow and
  binding, bounded exploit validation, environment differences, multi-target correlation.
- **Acceptance:** AC-M5-01…07, AC-M5-08…17.
- **Status (2026-12-02):** conditionally accepted. Browser/ZAP adapters and HTTPS replicas completed in M6; native macOS (I3) and real-model proposals remain unavailable (owner decisions); see m5-implementation.md and m6-implementation.md.

## M6 — Web console

- **Scope:** all console areas in [web-console-design.md](web-console-design.md); static export
  served by the service; Vitest + Playwright E2E; accessibility checks.
- **Note:** a foundational monitoring page lands in M1 to validate lifecycle behaviour visually.
- **Amendment:** UI-11…UI-21 (web-console-design §9).
- **Acceptance:** AC-M6-01…07, AC-M6-08…10.
- **Status (2026-12-02):** implemented with the M5 web-testing completion (relay-only isolation, HTTPS replicas, browser and ZAP adapters); at the acceptance gate; partial criteria listed in acceptance-criteria.md; see m6-implementation.md.

## M7 — Reporting and governance

- **Scope:** findings management (status changes, false positive, history), evidence viewer,
  ASVS matrix, reports (MD/JSON/CSV/HTML/SARIF), sanitized export, gate policies (default policy
  + YAML custom), risk acceptance, remediation tracking + verification, evidence integrity verify.
- **Amendment:** confirmation classes, validation states, production applicability, decision audit trail.
- **Acceptance:** AC-M7-01…06, AC-M7-07…09.
- **Status (2026-12-03):** implemented and validated locally on synthetic data. The milestone also delivered:
  - Git-history secret scanning;
  - R-48 relay hardening;
  - the outstanding M6 console functionality;
  - the persistent script-output standard;
  - public repository publication.

  At the acceptance gate; see m7-implementation.md.

## M8 — Framework validation

- **Scope:** vulnerable/hardened fixtures complete; held-out evaluation; metrics harness
  (`safe self-test --suite full`); prompt-injection suite; failure/recovery campaign; SAFE
  self-assessment and fixes.
- **Amendment:** authorization, AI-escalation/approval-forgery and production-restriction campaigns.
- **Acceptance:** AC-M8-01…05 (thresholds in validation-strategy §3), AC-M8-06…08.

## M9 — Documentation and v1.0.0 release

- **Scope:** Zensical manual (chapters: getting started, installation, startup/shutdown, console
  walkthrough, CLI reference, architecture, lifecycle, standards, scanners, AI providers and
  model selection, Claude Code integration, dynamic testing, native macOS testing, web/API
  testing, threat modeling, evidence, findings interpretation, coverage, release gates,
  remediation verification, public-repository security, resource management, troubleshooting,
  backup/recovery, upgrade/uninstall, extension development, tutorials, glossary); packaging
  (`uv tool install`, release wheel with console assets); public-release validation over
  history and artifacts; release workflow with SBOM and provenance; owner authorization to publish.
- **Acceptance:** AC-M9-01…06.
- **Status:** **closed 2026-12-06.** v1.0.0 published from `1659913` with verified attestations
  (docs/m9-release-readiness.md).

## M10 — Claude Status operational assessment (suspended)

- **Original scope:** a Deep assessment of a tagged Claude Status snapshot under the rules in
  [security-and-rules-of-engagement.md](security-and-rules-of-engagement.md) §4 and
  [macos-assessment-profile.md](macos-assessment-profile.md) §3.
- **Status: suspended indefinitely by the owner on 2026-12-06.**
  - Preparation and the owner-authorized AI phase had run with the published SAFE 1.0.0 on v1.2.0
    (docs/m10-assessment-plan.md), and the non-interference checks passed.
  - Findings are not adjudicated, no report is produced and nothing is remediated.
  - Private evidence is preserved, and the unused remainder of the included-credit authorization was revoked
    locally.
- **Effect on the framework:** the SAFE defects found are carried into M11 (G-12, G-13, G-22, G-24, G-25 and G-26 in
  the completion plan).

## M11 — Framework completion (closed 2026-12-07; v1.1.0 published; replaces "Operational refinements")

- **Scope:** close every Required gap in [framework-completion-plan.md](framework-completion-plan.md), in six stages:
  - C1: correctness, honesty and documentation;
  - C2: AI planning, authorization binding and recovery;
  - C3: AI finding quality;
  - C4: Swift/Objective-C static coverage;
  - C5: native macOS runtime assessment in the I3 VM;
  - C6: operability and the release.
- **Release:** v1.1.0.
- **Validation:** synthetic fixtures and purpose-built test applications only. USD 0 additional AI expenditure, and
  no live inference without explicit authorization.
- **Owner checkpoints:** approval of the plan, then the release authorization (with any optional decisions
  consolidated into it).
- **Acceptance:** AC-M11-01…23.
- **Result:** accepted 2026-12-07 with AC-M11-14 NOT MET (accepted limitation) and AC-M11-18 deferred; v1.1.0 published
  and verified 2026-12-07 ([m11-release-readiness.md](m11-release-readiness.md)).
- **After M11:** maintenance only (current state), unless the owner authorizes a new scope.

## Standalone readiness program (issue #5; owner revision 2026-12-13)

- **Objective:** finish standalone SAFE within an explicit deterministic supported profile; no Strix or other external
  platform dependency; optional AI capabilities kept, not expanded (Option 4B).
- **Workstreams:** R1 reconciliation, R4 requirement-level standards verification, R6 toolchain coverage and
  provenance, R7 pre-registered independent effectiveness validation, R8 readiness evaluation. R2, R3 and R5 are
  deferred; R9 (first operational assessment) is suspended until the owner accepts readiness and separately
  authorizes a target.
- **Definition and results:** [standalone-readiness-program.md](standalone-readiness-program.md),
  [standalone-readiness-report.md](standalone-readiness-report.md).
- **Result (2026-12-14):** readiness of 1.2.0 at `b122637` accepted by the owner (option A, explicit risk acceptance of
  the R7 v2 T1 and T7 shortfalls; formal NO-GO on the registered criteria preserved). **SAFE v1.2.0 published and
  verified** (tag `v1.2.0` on `b122637`). Program closed; **maintenance only**. Maintenance issues #8 and #9; dependency
  issues #2–#4. R9 needs a separate target and scope authorization; M10 suspended, M12 deferred indefinitely.

## M12 — Target B operational assessment (deferred)

- **Original scope:** a Deep assessment of a second real-world application in an isolated container stack with
  synthetic data.
- **Status:** deferred indefinitely by the owner on 2026-12-06. It is not a prerequisite for completion.
- **Acceptance (if ever resumed):** AC-M12-01…04.

## Backlog recorded during M8 (not M8 requirements)

These are improvements, not acceptance criteria. Items now required for completion are classified in
framework-completion-plan.md §4 (AI finding normalization → G-16; contextual severity → G-17; console finding
categories → G-33); the rest stay optional. Mandatory M8 work is in docs/m8-closure-matrix.md.

- **Severity calibration on owner-reviewed sets (from Stage E, 2026-12-06):** the ADR-0047 rubric met the independent
  criterion, but over-rates on corpus v1. The unguided proposal matches it on set S. Candidates:
  - deployment context declared per target;
  - more low and informational references;
  - an owner-reviewed severity set for the next measurement.

  Any change needs a new registered evaluation.

- **Console:** show finding categories (ADR-0041) next to evidence classes. The reports already do.
- **Reports:** a product-level, weakness-grouped final severity that merges scanner and AI findings. The evaluation
  derives it today (ADR-0040).
- **Scanner severity calibration:** contextual severities for rule-level scanner hits. Re-measure on a new held-out
  set; never tune against an existing one.
- **Static held-out sets:** add ASVS references (authored with CWEs only), and replace the deprecated CWE-377 in a
  new set version.
- **Corpus v2:** apply the owner-approved ground-truth corrections and gap additions as a new, versioned corpus.
- **Accessibility:** other screen readers and browsers (for example NVDA or JAWS on Windows) when Windows support is
  in scope.
- **AI finding normalization and reproducibility (post-v1.0; owner decision 2026-12-06):** stable identities and
  normalization for AI findings, so run-to-run inventories can be compared. Measured today: supported-finding Jaccard
  0.505 (docs/m8-consistency-disposition.md).
- **ASVS mapping (non-essential improvements; owner decision 2026-12-06):** candidate retrieval for items like
  `iota-10` (an acceptable id never retrieved), fewer extra ids beside a correct one (id-level precision 86.8 %), and
  the handling of ambiguous items.

## Owner decisions

| ID | Decision | Needed by | Recommendation |
|---|---|---|---|
| D1 | Naming | — | **Decided 2026-12-01:** SAFE / `safe` / SAFE Console; distribution `safe-assessment-framework`, import `safe_framework`; repository `audiophreak/safe`; workspace migration deferred (ADR-0001) |
| D2 | Licence | — | **Decided 2026-12-01:** Apache-2.0 (ADR-0010); third-party licences reviewed separately |
| D3 | Claude account/plan and paid-usage authorization | **Decided in the M4 assignment** (preferences; USD 0 default; no live inference during M4) | ADR-0023, ai-billing-policy |
| D4 | Scanner installation method and timing (Homebrew formulae listed in `packaging/Brewfile.scanners`) | M3 start | Owner installs mandatory tier at M3 start |
| D5 | Claude subscription integration policy | **Open at the M4 gate:** enabling `claude_code`/`anthropic_api` | Provider-independent engine implemented; fake and manual operational; no claim of provider approval; no credential handling (ADR-0022) |
| D6 | Publication of the repository | M9 | After public-release checks pass |
