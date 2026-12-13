# SAFE manual

SAFE (Security Assessment Framework for Everyone) is an open-source application security assessment platform that
runs on your own Mac. It assesses application repositories you have registered and are authorized to assess. You
operate it through the `safe` command or through the SAFE Console in your browser. Everything stays on your machine:
state, evidence and reports are private local files by default. Optional authorized AI providers can receive manifest-approved content; live inference is off by default.

This manual covers SAFE **1.2.0** (readiness candidate; the latest published release is 1.1.0). It describes what this release actually does. Planned features that are not
part of this release are named as such.

!!! warning "Current operational readiness"
    **Current readiness (2026-12-13): beta; standalone readiness candidate awaiting the owner's acceptance.** SAFE 1.2.0 completes the revised standalone deterministic profile ([issue #5](https://github.com/audiophreak/safe/issues/5), owner revision 2026-12-13; [supported profile and exclusions](https://github.com/audiophreak/safe/blob/main/docs/standalone-readiness-program.md)). It is not designated production-ready before that acceptance, and real application assessments stay on hold until the acceptance and a separate target and scope authorization.

!!! warning "What SAFE is, and what it is not"
    SAFE produces **evidence-backed findings** and an **evidence-based release recommendation**. It does not certify
    an application as secure.

    - A completed assessment is not comprehensive assurance.
    - AI-supported findings are hypotheses. They are never presented as confirmed vulnerabilities.
    - SAFE does not replace professional security judgment.

    Read [Known limitations and accepted risks](limitations.md) before relying on any result.

## What SAFE 1.2.0 does

| Capability | Status in 1.2.0 |
|---|---|
| Static analysis with pinned, checksum-verified scanners (secrets, dependencies, SAST, shell, SBOM), sandboxed with macOS Seatbelt | Supported |
| Standards catalogs (OWASP ASVS 5.0.0, CWE, CVSS v4.0 tables, OWASP Top 10, API Top 10, WSTG, MASVS), imported from official artifacts with pinned hashes | Supported |
| Requirement-level OWASP ASVS 5.0.0 verification from deterministic scanner evidence (23 requirements with a SAFE method; at most PARTIALLY VERIFIED from a clean scan; all other requirements NOT TESTED with a reason; `safe standards methods`) | Supported since 1.2.0 (see [Coverage](coverage.md)) |
| AI-assisted architecture review, threat modeling, white-box review and an independent challenge | Supported with the owner-operated **manual** workflow and the official **Anthropic API** provider (owner-configured; see [AI providers](ai-providers.md)) |
| Dynamic testing of **SAFE-built, disposable container replicas** with P1–P5 policies and per-action owner approvals, including a containerized browser and OWASP ZAP | Limited to the allowlisted nginx base image and deterministic proposals (needs Docker Desktop); general multi-service and application-specific authenticated testing are not supported |
| Reports (JSON, SARIF 2.1.0, Markdown, HTML, CSV), evidence integrity verification, release gate, risk acceptance, remediation verification | Supported |
| SAFE Console: a local web UI on `127.0.0.1` | Supported |
| Native macOS runtime observation in a disposable VM (I3) | Supported since 1.1.0: typed observation, no exploit validation (see [Native macOS testing](macos-testing.md)) |
| Swift and Objective-C source rules; backup, restore and controlled deletion; owner billing and AI-permission commands | Supported since 1.1.0 (measured limits in [Limitations](limitations.md)) |
| Automated Claude Code (`claude -p`) as a provider | **Not supported** in 1.2.0 (see [Claude Code](claude-code.md)) |
| Linux and Windows | **Not supported.** SAFE 1.2.0 supports macOS on Apple silicon |

## Principles you will meet everywhere

1. **Evidence over assertion.** Model output alone never confirms a vulnerability. Confirmation comes only from
   SAFE's deterministic checks or a runtime reproduction under an approved action.
2. **Secure by default.**
   - SAFE listens only on loopback, and console sessions are authenticated.
   - It uses no sudo and has no auto-start.
   - Live AI is disabled until you enable it, and additional AI spending is USD 0 by default.
3. **Non-destructive.** Targets are snapshotted before analysis. Active testing runs only against isolated replicas
   that an authorization manifest names.
4. **Hostile-input aware.**
   - Target code, documentation, AI instruction files and model output are untrusted data.
   - SAFE never loads a target's hooks, MCP servers or agent settings.
5. **Honest coverage.** Anything not verified is reported `NOT TESTED`, never as a pass.

## How this manual is organized

- **[Getting started](getting-started.md):** install SAFE and run a first assessment, then configure SAFE and start
  and stop its service.
- **Using SAFE:** the console, the CLI, targets and authorization, the assessment lifecycle, each analysis
  discipline, and the AI providers.
- **Results:** evidence, findings and severity, coverage, the release gate and remediation.
- **Administration:** architecture, resources, backup, upgrade and uninstall, troubleshooting, and contributing.
- **Release:** known limitations, the release notes, and a glossary.
- **Reference:** every CLI command and every configuration key, generated from the code.

Design records, decisions (ADRs) and the evaluation evidence behind this release are in the repository's
[`docs/`](https://github.com/audiophreak/safe/tree/main/docs) directory.
