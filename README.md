# SAFE — Security Assessment Framework for Everyone

**SAFE is an open-source, locally hosted application security assessment platform that combines
deterministic security tooling, advanced AI reasoning, adaptive dynamic testing, threat modeling,
and standards-based security verification through a unified web console and CLI.**

> [!WARNING]
> **SAFE is under active development and is not released.** Version `0.1.0.dev1` is pre-release
> software. It is not production-ready, its interfaces may change, and no formal release (v1.0)
> exists. Progress and every open acceptance exception are tracked in
> [PROJECT-STATUS.md](PROJECT-STATUS.md).

**Status: milestone M7 (reporting and release governance) in progress.** M1–M5 accepted or
conditionally accepted; M6 (SAFE Console) conditionally accepted.

What works today, locally on macOS (Apple silicon):

- Sandboxed static scans: `safe assess TARGET --static`.
- AI sessions with the offline fake or manual provider (`safe ai …`).
  - **Real inference is disabled.**
  - SAFE makes no claim that Anthropic has approved its integration.
- Dynamic testing of **SAFE-built, verified, disposable container replicas** of web/API targets
  (`safe dynamic …`):
  - P1–P5 policy enforcement;
  - per-action owner approvals;
  - HTTPS replicas with explicit test trust;
  - containerised browser and OWASP ZAP operations.
- The SAFE Console: a local web UI on loopback (`safe console`).

Not available or not yet validated:

- native macOS runtime testing (needs a disposable macOS VM);
- live AI providers;
- Linux support: hosted CI runs the test suite on Linux, but Linux is not a supported platform
  until that validation is complete.

Detection has been measured only on SAFE's synthetic fixtures. See
[docs/milestone-roadmap.md](docs/milestone-roadmap.md) and
[docs/known-limitations.md](docs/known-limitations.md).

## What SAFE will do

- Assess a local application repository that you have explicitly registered and authorized.
- Run deterministic scanners (secrets, dependencies, SAST, SBOM) through a common adapter
  interface, and never treat a scanner failure as a clean result.
- Use an AI model you select — never a hard-coded one — for threat modeling, white-box review,
  and AI-directed dynamic testing, with the engine (not the model) enforcing scope and tools.
- Verify against versioned, provenance-tracked standards catalogs (OWASP ASVS 5.0.0, CWE, CVSS 4.0, …).
- Produce evidence-backed findings, ASVS requirement-level coverage, SARIF/Markdown/HTML/JSON/CSV
  reports and a release recommendation (GO, CONDITIONAL GO, NO-GO, INSUFFICIENT EVIDENCE).
- Run long assessments as durable, resumable state machines that survive browser closes and
  service restarts, with honest progress reporting (no fabricated percentages).

## Design principles

1. **Evidence over assertion.** Model output alone never confirms a vulnerability.
2. **Secure by default.** Loopback only, authenticated local sessions, Host/Origin/CSRF checks,
   no permissive CORS, no sudo.
3. **Non-destructive.** Targets are snapshotted; active testing only against isolated,
   owner-approved targets listed in an authorization manifest.
4. **Hostile-input aware.** Target code, docs, AI instruction files and responses are untrusted
   data; target hooks/MCP/agent settings are never loaded.
5. **One engine.** The CLI and the web console share one engine, state model and authorization layer.
6. **Provider-neutral AI.** Model adapters; requested and effective models are recorded; no silent
   substitution.

## Try the M1 engine (local checkout)

Requires Python ≥ 3.13, [uv](https://docs.astral.sh/uv/) and git. Everything stays on this machine.

```bash
uv sync --locked
uv run safe doctor                                   # read-only environment check
uv run safe init                                     # private state + evidence directories
uv run safe target add ~/Projects/example-app --name example-app --attest
uv run safe assess example-app --simulate --wait     # engine validation; NO security analysis
uv run safe serve --detach && uv run safe open       # local service + console monitor page
uv run safe self-test                                # installation self-test (temporary SAFE home)
```

M1 commands: `doctor`, `init`, `target add|list|show|remove`, `assess`, `status`, `stop`, `resume`,
`logs`, `serve`, `shutdown`, `open`, `self-test`, `version` — see
[docs/cli-reference.md](docs/cli-reference.md) and [docs/local-api.md](docs/local-api.md). The full
planned command set (`report`, `gate`, `verify`, …) is design only: [docs/cli-design.md](docs/cli-design.md).

Naming: product **SAFE**, command `safe`, web interface **SAFE Console**, Python distribution
`safe-assessment-framework`, import package `safe_framework` (ADR-0001).

## Documentation

| Topic | Document |
|---|---|
| M1 implementation | [docs/m1-implementation.md](docs/m1-implementation.md) |
| M2 implementation (standards engine, amendment schemas) | [docs/m2-implementation.md](docs/m2-implementation.md) |
| M3 implementation (sandboxed static scanners) | [docs/m3-implementation.md](docs/m3-implementation.md) |
| M4 implementation (AI engine, providers, disclosure, billing) | [docs/m4-implementation.md](docs/m4-implementation.md) |
| M5 implementation (runtime isolation, dynamic testing, approvals) | [docs/m5-implementation.md](docs/m5-implementation.md) |
| AI billing policy / AI data-disclosure policy | [docs/ai-billing-policy.md](docs/ai-billing-policy.md) · [docs/ai-data-disclosure-policy.md](docs/ai-data-disclosure-policy.md) |
| M5 isolation architecture | [docs/m5-isolation-architecture.md](docs/m5-isolation-architecture.md) |
| AC-M3-11 owner review (copy-ready) | [docs/ac-m3-11-owner-review.md](docs/ac-m3-11-owner-review.md) |
| Scanner inventory | [docs/scanner-inventory.md](docs/scanner-inventory.md) |
| CLI reference (M1–M5) | [docs/cli-reference.md](docs/cli-reference.md) |
| Local API (M1–M5) | [docs/local-api.md](docs/local-api.md) |
| Configuration | [docs/configuration.md](docs/configuration.md) |
| Known limitations | [docs/known-limitations.md](docs/known-limitations.md) |
| Targets, testing policies, exploit approvals (design) | [docs/targets-and-testing-policies.md](docs/targets-and-testing-policies.md) |
| Risk register | [docs/risk-register.md](docs/risk-register.md) |
| Development & local validation | [docs/development.md](docs/development.md) |
| Naming and workspace migration | [docs/naming-and-migration.md](docs/naming-and-migration.md) |
| Third-party licensing | [docs/third-party-licensing.md](docs/third-party-licensing.md) |
| Requirements | [docs/requirements.md](docs/requirements.md) |
| Architecture | [docs/architecture.md](docs/architecture.md) |
| Threat model (of SAFE itself) | [docs/threat-model.md](docs/threat-model.md) |
| Standards strategy | [docs/standards-strategy.md](docs/standards-strategy.md) |
| Scanner strategy | [docs/scanner-strategy.md](docs/scanner-strategy.md) |
| AI assessment architecture | [docs/ai-assessment-architecture.md](docs/ai-assessment-architecture.md) |
| AI-directed dynamic testing | [docs/dynamic-testing-architecture.md](docs/dynamic-testing-architecture.md) |
| Native macOS profile | [docs/macos-assessment-profile.md](docs/macos-assessment-profile.md) |
| Web console | [docs/web-console-design.md](docs/web-console-design.md) |
| Assessment lifecycle | [docs/assessment-lifecycle.md](docs/assessment-lifecycle.md) |
| Process supervision | [docs/process-supervision.md](docs/process-supervision.md) |
| Local hosting | [docs/local-hosting.md](docs/local-hosting.md) |
| Evidence and data model | [docs/evidence-and-data-model.md](docs/evidence-and-data-model.md) |
| Rules of engagement | [docs/security-and-rules-of-engagement.md](docs/security-and-rules-of-engagement.md) |
| CLI design | [docs/cli-design.md](docs/cli-design.md) |
| Resource management | [docs/resource-management.md](docs/resource-management.md) |
| Public repository governance | [docs/public-repository-governance.md](docs/public-repository-governance.md) |
| Validation strategy | [docs/validation-strategy.md](docs/validation-strategy.md) |
| Milestone roadmap | [docs/milestone-roadmap.md](docs/milestone-roadmap.md) |
| Requirements traceability | [docs/requirements-traceability.md](docs/requirements-traceability.md) |
| Acceptance criteria | [docs/acceptance-criteria.md](docs/acceptance-criteria.md) |
| Architecture decisions | [docs/adr/](docs/adr/) |

## Supported platforms (target)

- macOS 14+ on Apple silicon (arm64): full functionality, including native macOS profiles.
- Linux (arm64/x86_64): assessment engine, CLI and headless operation; no native macOS testing.

## Status, security and licence

- Progress: [PROJECT-STATUS.md](PROJECT-STATUS.md)
- Reporting a vulnerability in SAFE: [SECURITY.md](SECURITY.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md)
- Licence: Apache License 2.0 (owner decision D2) — see [LICENSE](LICENSE) and
  [docs/third-party-licensing.md](docs/third-party-licensing.md).
  Third-party standards catalogs keep their own licences (e.g. OWASP ASVS is CC BY-SA 4.0) and
  are imported, attributed and stored separately; see [docs/standards-strategy.md](docs/standards-strategy.md).

SAFE is an independent project. It is not affiliated with OWASP, MITRE, FIRST, NIST, Apple or
Anthropic. Product names are trademarks of their owners.
