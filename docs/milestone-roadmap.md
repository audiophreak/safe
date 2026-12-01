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
    M9 --> M10[M10 Claude Status]
    M10 --> M11[M11 Refinements]
    M11 --> M12[M12 Target B]
```

## M0 — Architecture and requirements (this milestone)

- **Deliverables:** repository skeleton, governance files, all `docs/*.md`, ADRs, public-release
  check tool, local Git repository.
- **Acceptance:** AC-M0-01…06.

## M1 — Core assessment engine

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
- **Acceptance:** AC-M2-01…06.

## M3 — Deterministic scanner integration

- **Scope:** adapter contract + contract test kit; adapters: Gitleaks, OSV-Scanner, Semgrep (+
  SAFE rule packs for P0 profiles), Syft, ShellCheck, platform macOS inspection (codesign, spctl,
  plutil, launchd plist), Trivy, zizmor, Bandit, pip-audit, npm audit (consent); SARIF import;
  normalization + dedupe; Quick depth end-to-end on fixtures. Tool installation remains an owner
  action (`packaging/Brewfile.scanners`).
- **Acceptance:** AC-M3-01…06.

## M4 — AI assessment engine

- **Scope:** model adapter contract; fake adapter; Claude Code CLI adapter (stream-json, safe
  mode, tool restriction, JSON Schema output, session/resume, cancel, model verification, spend
  classes and budget ledger); API-key adapter (opt-in, Keychain); AI view builder (scope,
  exclusion, redaction); prompts v1 for architecture discovery, threat modeling, white-box
  review, challenge pass, remediation verification; ledger; Standard depth end-to-end.
- **Dependencies:** owner decision D3 (plan/spend) before any real-model contract test.
- **Acceptance:** AC-M4-01…08.

## M5 — AI-directed dynamic assessment engine

- **Scope:** authorization manifest + approval flow; policy enforcement point; egress proxy;
  rate limiting; adapters `http`, `openapi`, `api-contract`, `browser` (Playwright), `zap`,
  `process`, `fs-observe`, `proc-observe`, `ipc-observe`, `regression`; `macos-app` (AX) behind
  permission checks; hypothesis/action loop; runtime evidence rules; cleanup inventory.
- **Acceptance:** AC-M5-01…07.

## M6 — Web console

- **Scope:** all console areas in [web-console-design.md](web-console-design.md); static export
  served by the service; Vitest + Playwright E2E; accessibility checks.
- **Note:** a foundational monitoring page lands in M1 to validate lifecycle behaviour visually.
- **Acceptance:** AC-M6-01…07.

## M7 — Reporting and governance

- **Scope:** findings management (status changes, false positive, history), evidence viewer,
  ASVS matrix, reports (MD/JSON/CSV/HTML/SARIF), sanitized export, gate policies (default policy
  + YAML custom), risk acceptance, remediation tracking + verification, evidence integrity verify.
- **Acceptance:** AC-M7-01…06.

## M8 — Framework validation

- **Scope:** vulnerable/hardened fixtures complete; held-out evaluation; metrics harness
  (`safe self-test --suite full`); prompt-injection suite; failure/recovery campaign; SAFE
  self-assessment and fixes.
- **Acceptance:** AC-M8-01…05 (thresholds in validation-strategy §3).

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

## M10 — Claude Status operational assessment

- Deep assessment of a tagged Claude Status snapshot under the rules in
  [security-and-rules-of-engagement.md](security-and-rules-of-engagement.md) §4 and
  [macos-assessment-profile.md](macos-assessment-profile.md) §3, with the owner-selected
  high-reasoning model. Deliverable: private report + gate recommendation; no changes to Claude Status.
- **Acceptance:** AC-M10-01…04.

## M11 — Operational refinements

- Lessons learned, SAFE defect fixes, new regression tests and fixtures generalized from (not
  copying) Claude Status observations; release v1.1.0 (or patch per SemVer).
- **Acceptance:** AC-M11-01…03.

## M12 — Target B operational assessment

- Deep assessment of the second real-world application (a private full-stack web application)
  from a tagged snapshot in an isolated container stack with synthetic data; no production
  infrastructure, production data, provider credentials or external provider calls.
- **Acceptance:** AC-M12-01…04.

## Owner decisions

| ID | Decision | Needed by | Recommendation |
|---|---|---|---|
| D1 | Product/CLI name: **SAFE** / `safe` (from the owner's tagline) vs the brief's ASAF / `asaf`; repository name `application-security-framework` kept or renamed | M1 start | SAFE / `safe`; keep the repository name (descriptive; avoids collisions with generic "safe" names) |
| D2 | Licence: Apache-2.0 vs MIT | M1 start (before first public commit) | Apache-2.0 |
| D3 | Claude account/plan: the plan reported by the standalone CLI differs from the plan stated in the brief (details in the owner's private notes). Confirm which account SAFE should use; authorize (or not) Fable usage-credit spend with a cap | M4 real-model tests; M10 | Sign the CLI in to the Max account if that is intended; keep spend authorization off by default |
| D4 | Scanner installation method and timing (Homebrew formulae listed in `packaging/Brewfile.scanners`) | M3 start | Owner installs mandatory tier at M3 start |
| D5 | Accept documented policy risk of distributing a tool that drives the user's own `claude` login, with API-key provider as the documented alternative | M9 publication | Accept, with clear user-facing guidance |
| D6 | Publication of the repository | M9 | After public-release checks pass |
