# SAFE — Security Assessment Framework for Everyone

**SAFE is an open-source, locally hosted application security assessment platform that combines
deterministic security tooling, advanced AI reasoning, adaptive dynamic testing, threat modeling,
and standards-based security verification through a unified web console and CLI.**

> **Status: M0 (architecture and requirements).** This repository currently contains design
> documentation only. No assessment capability is implemented yet. Nothing described below should
> be read as working software until the milestone that delivers it is accepted
> (see [docs/milestone-roadmap.md](docs/milestone-roadmap.md)).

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

## Planned interfaces

```bash
safe doctor          # read-only environment and prerequisite check
safe serve           # start the local service (loopback) ; safe open — open the console
safe assess TARGET --depth standard
safe status ASSESSMENT_ID ; safe stop ASSESSMENT_ID ; safe resume ASSESSMENT_ID
safe report ASSESSMENT_ID --format sarif
safe gate ASSESSMENT_ID   # release recommendation; never deploys anything
```

See [docs/cli-design.md](docs/cli-design.md) for the full command reference (design).

## Documentation

| Topic | Document |
|---|---|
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
- Licence: Apache License 2.0 (proposed, pending owner approval) — see [LICENSE](LICENSE).
  Third-party standards catalogs keep their own licences (e.g. OWASP ASVS is CC BY-SA 4.0) and
  are imported, attributed and stored separately; see [docs/standards-strategy.md](docs/standards-strategy.md).

SAFE is an independent project. It is not affiliated with OWASP, MITRE, FIRST, NIST, Apple or
Anthropic. Product names are trademarks of their owners.
