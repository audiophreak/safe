# SAFE — Security Assessment Framework for Everyone

**SAFE is an open-source, locally hosted application security assessment platform. It combines sandboxed
deterministic scanners, standards mapping and coverage accounting, owner-approved AI review, isolated dynamic testing and an
evidence-based release gate, through a local web console and a CLI.**

Readiness candidate **1.2.0** (latest published release: 1.1.0) · macOS on Apple silicon · Apache-2.0 · [User manual](docs/manual/index.md) ·
[Release notes](docs/manual/release-notes.md) · [Known limitations](docs/manual/limitations.md)

> [!IMPORTANT]
> **Current readiness (2026-12-13): beta; standalone readiness candidate awaiting the owner's acceptance.** SAFE 1.2.0 completes the revised standalone deterministic profile ([issue #5](https://github.com/audiophreak/safe/issues/5), owner revision 2026-12-13; [supported profile and exclusions](https://github.com/audiophreak/safe/blob/main/docs/standalone-readiness-program.md)). It is not designated production-ready before that acceptance, and real application assessments stay on hold until the acceptance and a separate target and scope authorization.
>
> SAFE produces evidence-backed findings and a release *recommendation*. It does not certify that an application is
> secure, and a completed assessment is not comprehensive assurance. AI-supported findings are hypotheses, never
> confirmed vulnerabilities, and SAFE does not replace professional security judgment. Read the
> [known limitations](docs/manual/limitations.md) before relying on any result.

## What SAFE does

| Capability | In 1.2.0 |
|---|---|
| **Static analysis** | Pinned, checksum-verified scanners (Gitleaks, OSV-Scanner, Semgrep CE, Bandit, ShellCheck, Syft and SAFE native checks) in a macOS Seatbelt sandbox without network |
| **Standards** | OWASP ASVS 5.0.0, CWE, FIRST CVSS v4.0, OWASP Top 10, API Top 10, WSTG and MASVS, imported from official artifacts with pinned hashes; coverage with explicit denominators; requirement-level ASVS 5.0.0 verification for the 23 requirements SAFE's deterministic scanners can partly check (never PASS from a clean scan; the rest NOT TESTED) |
| **AI review** | Architecture, threat model, white-box review and an independent challenge. Runs with your own Claude Code session (manual workflow) or the official Anthropic API (owner-configured). Disclosure is approved by hash; USD 0 additional spending by default |
| **Dynamic testing** | Disposable container replicas with P1–P5 policies and per-action approvals, a containerized browser and OWASP ZAP (one allowlisted nginx base image; deterministic proposals only; no general multi-service replica support) |
| **Results** | Evidence classes, a contextual severity rubric, reports in JSON, SARIF, Markdown, HTML and CSV, an integrity check, a release gate, risk acceptance and remediation verification |
| **SAFE Console** | A local web UI on `127.0.0.1` with one-time sign-in; audited against WCAG 2.2 AA |
| **Native macOS (1.1.0)** | Swift/Objective-C rules and runtime observation of signed apps in a disposable, network-isolated macOS VM (I3) |
| **Operations (1.1.0)** | Owner commands for billing authorization and AI permission, AI coverage and replan, backup/restore and controlled deletion |

State, evidence and reports are local by default. Optional authorized AI providers can receive manifest-approved content; live inference is off by default. No administrator rights are needed, and nothing starts at login.

## Quick start — controlled synthetic validation only

The commands install the latest published release (1.1.0); 1.2.0 is the readiness candidate on `main`.

Use a purpose-built synthetic fixture, not an operational application. Do not rely on this workflow as comprehensive assurance.

```bash
gh release download v1.1.0 --repo audiophreak/safe
shasum -a 256 -c SHA256SUMS
gh attestation verify safe_assessment_framework-1.1.0-py3-none-any.whl --repo audiophreak/safe
uv tool install --python 3.14 ./safe_assessment_framework-1.1.0-py3-none-any.whl

safe doctor && safe init
safe tools install gitleaks osv-scanner osv-db syft shellcheck semgrep semgrep-rules bandit cyclonedx-schema sarif-schema
safe target add ~/Projects/synthetic-example --name example-app --attest
safe assess example-app --static --wait
safe report asm_…                 # the assessment id printed above
safe console                      # the web console
```

Step by step: [Installation](docs/manual/installation.md) and [Getting started](docs/manual/getting-started.md).
Requirements: macOS on Apple silicon, Python 3.13 or newer, [uv](https://docs.astral.sh/uv/) and Git. Docker Desktop
is needed only for dynamic testing.

## Design principles

1. **Evidence over assertion.** Model output alone never confirms a vulnerability.
2. **Secure by default.** Loopback only, authenticated local sessions, Host/Origin/CSRF checks, no sudo, live AI off
   and additional AI spending USD 0 until you decide otherwise.
3. **Non-destructive.** Targets are snapshotted. Active testing runs only against isolated replicas named in an
   authorization manifest.
4. **Hostile-input aware.** Target code, documentation, AI instruction files and model output are untrusted data.
   A target's hooks, MCP servers and agent settings are never loaded.
5. **Honest coverage.** Anything not verified is `NOT TESTED`, never a pass.
6. **Provider-neutral AI.** Requested and effective models are recorded, and silent substitution is refused.

## Documentation

- **[User and administrator manual](docs/manual/index.md):** build it locally with
  `uv run --group docs zensical build --strict`, or read the Markdown here.
- **[CLI reference](docs/manual/reference/cli.md)** and **[configuration reference](docs/manual/reference/configuration.md):**
  generated from the code.
- **Design and decisions:** [architecture](docs/architecture.md), [ADRs](docs/adr/),
  [threat model of SAFE](docs/threat-model.md), [rules of engagement](docs/security-and-rules-of-engagement.md),
  [requirements](docs/requirements.md) and [traceability](docs/requirements-traceability.md).
- **Validation evidence:** [M8 closure matrix](docs/m8-closure-matrix.md),
  [evaluation report](docs/m8-evaluation-report.md), [known limitations (full record)](docs/known-limitations.md).
- **Project status and history:** [PROJECT-STATUS.md](PROJECT-STATUS.md), [CHANGELOG.md](CHANGELOG.md).

## Status, security and licence

- Reporting a vulnerability in SAFE: [SECURITY.md](SECURITY.md). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md).
- Licence: Apache License 2.0; see [LICENSE](LICENSE) and [third-party licensing](docs/third-party-licensing.md).
- Third-party standards catalogs keep their own licences (for example OWASP ASVS is CC BY-SA 4.0). They are
  imported, attributed and stored separately, never bundled.
- Naming: product **SAFE**, command `safe`, web interface **SAFE Console**, distribution
  `safe-assessment-framework`, import package `safe_framework`.

SAFE is an independent project. It is not affiliated with OWASP, MITRE, FIRST, NIST, Apple or Anthropic, and it does
not claim that Anthropic has approved its Claude integration. Product names are trademarks of their owners.
