# Changelog

All notable changes to SAFE are recorded here. The project follows [Semantic Versioning](https://semver.org/).
Milestone detail and every decision are in [PROJECT-STATUS.md](PROJECT-STATUS.md).

## 1.2.0 — 2026-12-14

The standalone readiness program (issue #5, owner revision 2026-12-13). Supported profile and exclusions: [docs/standalone-readiness-program.md](docs/standalone-readiness-program.md).
Readiness evaluation: R7 v1 NO-GO (five of eleven effectiveness thresholds not met) accepted by the owner, who
authorised one bounded improvement cycle. Its single re-measurement on a new independent held-out set (R7 v2,
candidate `b122637`) met 9 of 11 thresholds; T1 overall recall (87.8 %) and the T7 verification rate (89.2 %, no false
"fixed") stay NOT MET. Formal result NO-GO on the registered criteria (preserved). **The owner accepted the two
shortfalls as documented limitations and accepted operational readiness of 1.2.0 at `b122637` within the approved
standalone profile on 2026-12-14** (explicit risk acceptance; [docs/standalone-readiness-report.md](docs/standalone-readiness-report.md)
§14; maintenance issues #8 and #9). The validated artifacts keep the `Beta` package classifier.

### Added

- **Improvement cycle after R7 v1 (owner decision 2026-12-13).** SAFE-authored Semgrep rule packs for JavaScript/
  TypeScript (SQL and NoSQL built from strings, JWT decoding without verification and the `none` algorithm, cookie and
  session flags, weak hashes, ciphers, ECB and static IVs, disabled TLS verification, request data reaching file paths,
  outbound URLs, deep merges, `vm` and template compilers, unsafe YAML and unserialisation, insecure randomness,
  hard-coded JWT secrets, CORS with credentials, low PBKDF2 iterations), Python (lxml and SAX external entities, SSRF and
  file responses from request data in Flask, Django and FastAPI, cookie and session flags, framework debug switches,
  open redirects, unfiltered tar extraction) and IaC (Kubernetes root users, containers that may run as root,
  capabilities, sensitive host paths, credential env values; Terraform internet-open ingress and plaintext listeners;
  Dockerfile remote scripts, unverified downloads, baked-in credentials, world-writable files, unpinned base images).
  Developed on SAFE-authored development fixtures (`tests/r7_cycle_dev_fixtures.py`), never on held-out content.
- ASVS method inventory `safe-asvs-methods` 1.1.0: JavaScript/TypeScript coverage for 1.3.7, 1.5.2, 3.3.1, 3.3.4, 9.1.1,
  11.3.2, 11.4.1 and 12.3.2 (each backed by at least two rules); Terraform plaintext listeners can fail 12.3.1 and IaC
  credentials 13.3.1.
- IaC findings carry a resource identity; IaC scans record the resource inventory per file.
- **Requirement-level ASVS 5.0.0 verification (R4).** A SAFE-authored, versioned verification-method inventory
  (`safe-asvs-methods` 1.0.0, 23 requirements) turns deterministic scanner evidence into FAIL or PARTIALLY VERIFIED
  results (never PASS from a clean scan); every other requirement stays NOT TESTED with a reason. Independently
  reviewed. New `safe standards methods`.
- Semgrep scanner runs record scanned files per SAST-supported language.

### Changed

- SAFE reports security-category community Semgrep rules only; non-security results are counted per category in the
  scanner run's `coverage.not_reported`. Two imprecise community rules are replaced by SAFE rules. Bandit import
  notices are folded into a call-level finding of the same CWE in the same file.
- IaC finding fingerprints use file, resource and rule instead of the line, so a moved IaC finding keeps its identity.
  History comparisons between an assessment made before and after this change show IaC findings as resolved and new
  once.
- The package classifier is `Development Status :: 4 - Beta` until the owner accepts operational readiness.
- Agent rules moved to `AGENTS.md` (`CLAUDE.md` imports it).

### Fixed

- Application-dependency scans against an OSV database older than 7 days (or undated) are partial, never clean.
- Lockfiles of ecosystems without an offline database (RubyGems, Packagist, SwiftURL) were silently ignored next to
  supported manifests and aborted the scan without explanation on their own; they now make the result partial or NOT
  TESTED with the reason.
- A Python-based scanner whose base interpreter changed after installation (e.g. a Homebrew Python patch upgrade) was
  still reported as installed and verified while every scan failed; it is now reported, and `safe tools install`
  quarantines the stale environment and reinstalls it.
- Remediation verification no longer reports a weakness as fixed when it only moved to another line of the same file.
- Remediation verification: a dependency advisory that still affects the package at its new version is `still_present`
  (was inconclusive); an IaC rule on another, still-existing resource no longer hides a fix; a dependency scan that is
  partial only because of lockfiles without an offline database counts for the scanned manifests when the database is
  fresh (R7 v1 finding T7).

### Security

- Console build dependency `cross-spawn` upgraded to 7.1.2 (Dependabot alerts 2, 12, 13; development-only).

## 1.1.0 — 2026-12-07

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
