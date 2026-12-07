# Changelog

All notable changes to SAFE are recorded here. The project follows [Semantic Versioning](https://semver.org/).
Milestone detail and every decision are in [PROJECT-STATUS.md](PROJECT-STATUS.md).

## 1.1.0 — release candidate (date set at publication)

The framework-completion release (M11). Release notes: [docs/manual/release-notes.md](docs/manual/release-notes.md).

### Added

- **AI planning and authorization controls (critical).** Plans are sized on the complete serialized request with a
  conservative token bound, an output reservation and a safety margin; every request is bounded and checked again
  before sending (context window, per-request limit, budgets, manifest binding). `safe ai coverage`, owner-approved
  `safe ai replan` (no silent retries) and AI coverage in every report.
- **Owner commands.** `safe ai billing show / authorize-included / revoke`, `safe target ai-permission`,
  `safe target context` (deployment context), `safe backup create / verify / restore`, `safe assessment purge`.
- **AI finding identities** and `safe ai compare` (normalized cross-run matching; informational).
- **Deployment context** applied to the AI severity rubric and as contextual scanner severities (only lowers; shown
  beside the original; gates unchanged).
- **Swift/Objective-C rule pack** (`safe-swift-objc.yaml`, ten weakness classes).
- **Native macOS runtime observation** in a disposable I3 VM: `safe dynamic native-start / native-run`.
- **Scanner memory limit** (resident memory of the tool's process tree).

### Changed

- `safe ai providers` shows each provider's billing state; availability is no longer shown as "ready".
- Included-credit authorizations are bound to one session manifest and checked per request (`manifest_binding`).
- Database schema version 9 (automatic migration with backup).
- Documented installation pins `--python 3.14`.
- The console's findings view shows the evidence class and finding category.

### Fixed

- Home-path redaction no longer mangles paths that contain a `home` directory component (`safe tools list --json`).

### Known limitations

- The Swift/Objective-C pack missed its held-out recall target (26/29) and flagged one hardened file.
- Model-directed dynamic proposals were not delivered (AC-M11-18; owner scope decision).
- See [docs/known-limitations.md](docs/known-limitations.md) (M11 section).

## 1.0.0 — 2026-12-06

The first release. The release date is the date of the GitHub release.
Release notes: [docs/manual/release-notes.md](docs/manual/release-notes.md).

### Added

- **Assessment engine (M1).**
  - Durable, resumable assessments with fenced writes and honest progress.
  - Identity-validated process supervision.
  - Snapshots of registered, owner-attested targets.
  - A local service on loopback only, and one-time console sign-in.
- **Standards (M2).** Hash-pinned import of the official OWASP ASVS 5.0.0, CWE, FIRST CVSS v4.0, OWASP Top 10, API
  Top 10, WSTG and MASVS artifacts; coverage states with explicit denominators; a CVSS v4.0 calculator compared
  independently against FIRST's reference calculator.
- **Static analysis (M3).** Pinned, checksum-verified scanners in a Seatbelt sandbox without network, normalized
  findings with CWE/CVE validation, SARIF import and export, and the SAFE macOS baselines.
- **AI engine (M4, M8).**
  - Providers and sessions: provider-independent sessions with the manual workflow and the official Anthropic API
    provider.
  - Disclosure controls: manifests approved by hash, context minimization and redaction.
  - Response handling: strict response schemas and requested/effective model checks.
  - Billing: preflight with per-request upper-bound reservation and included-credit ceilings.
  - Mapping and severity: grounded ASVS mapping (ADR-0046) and a contextual CVSS v4.0 severity rubric (ADR-0047).
- **Dynamic testing (M5, M6).**
  - Isolation and policy: disposable, digest-pinned container replicas with synthetic data; P1–P5 policies and a
    policy enforcement point.
  - Approvals: bound to the exact action, with expiry, revocation and replay protection.
  - Tools: a containerized browser and OWASP ZAP; HTTPS replicas with a disposable test CA.
- **SAFE Console (M6, M7, M8).** A local web UI for targets, assessments, findings, approvals, reports, risk and
  remediation; audited against WCAG 2.2 AA.
- **Reporting and governance (M7).**
  - Reporting: one canonical report rendered to JSON, SARIF 2.1.0, Markdown, HTML and CSV; private and shareable
    profiles; `safe verify`.
  - Governance: an evidence-class release gate under versioned policies; owner-only risk acceptance; remediation
    verified by re-test; a hash-chained governance audit.
- **Release-readiness validation (M8).** Held-out and independently authored evaluation sets, failure, authorization,
  prompt-injection and production-restriction campaigns, a SAFE self-assessment, and native macOS VM isolation
  validation.
- **Release (M9).**
  - Documentation: the user and administrator manual (Zensical), with CLI and configuration references generated
    from the code.
  - Release workflow: a tag-triggered workflow producing the wheel, sdist, `SHA256SUMS`, a CycloneDX SBOM, and
    signed build-provenance and SBOM attestations.
  - Install check: a clean-home installation and uninstall check.

### Fixed in the release preparation (M9)

- `safe doctor` reported the manual AI provider as unavailable and checked scanners on `PATH`. It now reports
  provider availability as `safe ai providers` does, and reports SAFE's own pinned tools.
- `safe status` labelled every security verdict "M1 performs no security analysis". The note now appears only for
  `NOT_ASSESSED`.
- Stale milestone labels were removed from CLI help and user-facing messages.

### Known limitations

See [docs/manual/limitations.md](docs/manual/limitations.md). Among them:

- Severity is approximate (±1 level).
- AI finding inventories are not reproducible between runs.
- Runtime validation is declaration-assisted.
- Dynamic replicas build from one allowlisted base image.
- There is no native macOS runtime testing and no automated Claude Code provider.
- macOS on Apple silicon only.
