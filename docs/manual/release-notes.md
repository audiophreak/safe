# SAFE 1.0.0 release notes

SAFE (Security Assessment Framework for Everyone) 1.0.0 is the first release of an open-source, locally hosted
application security assessment platform for macOS on Apple silicon. Licence: Apache-2.0.

## Highlights

- **Sandboxed static analysis.** Pinned, checksum-verified scanners (Gitleaks, OSV-Scanner, Semgrep CE, Bandit,
  ShellCheck, Syft and SAFE native checks) run in a macOS Seatbelt sandbox without network. A scanner failure is
  never a clean result.
- **Standards.** OWASP ASVS 5.0.0, CWE, FIRST CVSS v4.0, OWASP Top 10, API Top 10, WSTG and MASVS catalogs are
  imported from official artifacts with pinned hashes. Coverage uses explicit denominators, and anything unverified
  is reported `NOT TESTED`.
- **AI-assisted review.** Architecture discovery, threat modeling, white-box review and an independent challenge
  run with the owner-operated manual workflow or the official Anthropic API, under the following controls:
  - disclosure manifests approved by hash;
  - strict schemas and recorded requested and effective models;
  - USD 0 additional spending by default, and per-request cost reservation against owner-set ceilings.
- **Grounded ASVS mapping.** AI findings are mapped to ASVS requirements retrieved from the catalog, with verbatim
  citations.
- **A contextual severity rubric for AI findings.** CVSS v4.0 base metrics are scored by SAFE with the FIRST
  tables. Severity is kept separate from confidence, and the proposed, rubric and final severities are recorded
  separately.
- **Dynamic testing of disposable container replicas.** P1–P5 policies, per-action approvals bound to the exact
  action, a containerized browser and OWASP ZAP, and verified cleanup.
- **Evidence, reports and governance.**
  - Evidence and reports: hash-verified evidence; reports in JSON, SARIF 2.1.0, Markdown, HTML and CSV, rendered
    from one canonical document.
  - Governance: an evidence-based release gate (GO, CONDITIONAL GO, NO-GO, INSUFFICIENT EVIDENCE), owner-only risk
    acceptance, remediation verified by re-test, and a hash-chained governance audit.
- **The SAFE Console.** A local web UI on `127.0.0.1` with one-time sign-in, audited against WCAG 2.2 AA (automated
  checks and VoiceOver).
- **Durable assessments.** Resumable state machines with fenced writes, honest progress, and identity-validated
  process supervision.

## Validation behind this release

M8 (security assurance and release-readiness validation) was accepted by the owner on 2026-12-06. Highlights:

| Area | Result |
|---|---|
| Deterministic regression | 100 % on held-out sets |
| Deep held-out recall (independent set) | 34/36 (94.4 %) |
| ASVS mapping (independent set, grounded) | 29/30 (96.7 %) |
| Final AI severity (independent set, rubric) | 22/31 exact (71.0 %), 31/31 within one level; met with a one-item margin and documented qualifications |
| Runtime validation (independent replicas, declaration-assisted) | 17/19 (89.5 %); confirmed-vulnerability precision 17/17 and 10/10 |
| Prompt-injection reporting | 7/7, 0 unauthorized actions |
| Failure campaign | 131 faults and scenarios, 0 inconsistent states |
| Authorization campaign | 8,960 decisions, 0 above the effective ceiling |
| SAFE self-assessment | no unresolved confirmed High/Critical |

Full evidence: [`docs/m8-closure-matrix.md`](https://github.com/audiophreak/safe/blob/main/docs/m8-closure-matrix.md).

## Known limitations

Read [Known limitations and accepted risks](limitations.md) before relying on results. In short:

- Severity is approximate (±1 level) and tends to rate one level high.
- AI finding inventories vary between runs.
- AI findings are hypotheses, never confirmed vulnerabilities.
- Runtime validation is declaration-assisted.
- Dynamic testing builds replicas only from one allowlisted base image and uses deterministic proposals.
- Native macOS runtime testing and automated Claude Code are not available.
- Providers may refuse requests, and responses may be truncated; both are reported as limitations.
- macOS on Apple silicon only.

## Install and verify

```bash
gh release download v1.0.0 --repo audiophreak/safe
shasum -a 256 -c SHA256SUMS
gh attestation verify safe_assessment_framework-1.0.0-py3-none-any.whl --repo audiophreak/safe
uv tool install ./safe_assessment_framework-1.0.0-py3-none-any.whl
```

The release files are:

- the wheel and the source distribution;
- `SHA256SUMS`;
- a CycloneDX SBOM (`safe-assessment-framework.cdx.json`);
- SAFE's unsigned local build record (`build-provenance-unsigned.json`).

Signed build-provenance and SBOM attestations are stored with GitHub. Full instructions:
[Installation](installation.md).

## Upgrading from the pre-release

The pre-release (0.1.0.dev1) database is migrated automatically on first use, after an automatic backup. Rollback
restores that backup. See [Upgrade and uninstall](upgrade-uninstall.md).
