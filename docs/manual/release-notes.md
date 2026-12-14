# SAFE 1.2.0 release notes

SAFE 1.2.0 completes the standalone deterministic assessment profile ([issue #5](https://github.com/audiophreak/safe/issues/5), owner revision 2026-12-13; [supported profile and exclusions](https://github.com/audiophreak/safe/blob/main/docs/standalone-readiness-program.md)). It was developed and validated with synthetic fixtures, purpose-built test applications and isolated environments only; no real application was assessed. Additional AI expenditure was USD 0 and no live model inference was used.

**Readiness.** The owner accepted operational readiness of SAFE 1.2.0 within the approved standalone profile on 2026-12-14, with explicit risk acceptance of two effectiveness shortfalls (below). The formal result on the pre-registered criteria was NO-GO and stays recorded ([readiness report](https://github.com/audiophreak/safe/blob/main/docs/standalone-readiness-report.md)). The readiness claim covers only the supported profile. Real application assessments need a separate target and scope authorization. The package classifier stays `Development Status :: 4 - Beta` in these validated artifacts.

## What is new

- **Requirement-level OWASP ASVS 5.0.0 verification.** A versioned method inventory (`safe-asvs-methods` 1.1.0) turns deterministic scanner evidence into FAIL or PARTIALLY VERIFIED results for its requirements; a clean scan is never PASS, and every other requirement stays NOT TESTED with a reason (`safe standards methods`).
- **SAFE rule packs** for JavaScript/TypeScript, Python and infrastructure as code (Kubernetes, Terraform, Dockerfiles), and security-category-only reporting of community Semgrep rules.
- **Remediation identity.** IaC findings carry a resource identity; dependency findings are matched by package and advisory; a weakness that only moved within a file is not reported as fixed.
- **Honest dependency coverage.** Stale or undated advisory databases and lockfiles without an offline database make a scan partial or NOT TESTED, never clean.
- **Stale scanner environments** after a Python upgrade are detected and reinstalled by `safe tools install`.

## Measured results and limits

Independent effectiveness validation (R7), pre-registered thresholds, measured once on a new independently authored and reviewed held-out set (v2) after one bounded improvement cycle:

| Threshold | Result |
|---|---|
| T1 deterministic recall (≥ 90 %, every category ≥ 80 %) | 43/49 (87.8 %), every category ≥ 80 %: **not met** (accepted limitation) |
| T2 hardened twins | 0 confirmed High/Critical, 0 suspected: met |
| T3 strict precision (≥ 0.80) | 0.987: met |
| T4 severity within one level | 40/43: met |
| T5 reproducibility | 3/3: met |
| T6 ASVS agreement (≥ 90 %) | 130/138: met |
| T7 remediation (0 false fixed; ≥ 90 % verified) | 0 false fixed; 116/130 (89.2 %): **not met** (accepted limitation) |
| T8–T11 release decisions, integrity, privacy, honest untested scope | all met |

The first measurement (v1) met 6 of 11 and stays recorded. Known gaps are tracked in [issue #8](https://github.com/audiophreak/safe/issues/8) (a clean dependency scan lists no packages, so a fixed dependency can stay *inconclusive*) and [issue #9](https://github.com/audiophreak/safe/issues/9) (unflagged weakness forms). See [Limitations](limitations.md).

## Upgrade

Install the new wheel over the old one (`uv tool install --force --python 3.14 …`). The database schema stays 9. IaC findings get new fingerprints, so a history comparison across the upgrade shows them once as resolved and new ([Upgrade and uninstall](upgrade-uninstall.md)).

---

# SAFE 1.1.0 release notes

SAFE 1.1.0 completes the framework planned after 1.0.0 (milestone M11). It was developed and validated with synthetic
fixtures, purpose-built test applications and isolated environments only. Additional AI expenditure was USD 0 and no
live model inference was used for it.

## What is new

- **AI planning, authorization and recovery as critical controls.** SAFE sizes every AI work unit on the complete
  request it will send (system prompt, content, output schema) with a conservative token bound, reserves the output and
  keeps a safety margin, and checks every request again just before it is sent. A request that does not belong to the
  approved disclosure manifest is refused. Files the AI review did not see are listed (`safe ai coverage`) and in every
  report; a refused, truncated or denied unit can be re-planned by you under a new manifest (`safe ai replan`).
- **Owner commands instead of configuration edits.** Record or revoke an included-credit authorization
  (`safe ai billing`), change a target's AI permission (`safe target ai-permission`), declare its deployment context
  (`safe target context`), back up, verify and restore SAFE's data (`safe backup`) and purge an assessment's evidence
  into the quarantine (`safe assessment purge`). Each is audited.
- **Comparable AI findings.** `safe ai compare` normalizes and matches two sessions' AI findings.
- **Context-aware severity.** A declared deployment context lowers contextual severities to what that deployment
  allows and is shown beside every severity it changed.
- **Native macOS.** A Swift/Objective-C rule pack, and runtime observation of signed apps in a disposable,
  network-isolated macOS VM (`safe dynamic native-start`).
- **Resource limits.** Scanner tools are also limited in resident memory.

## Measured results and limits

| Criterion | Result |
|---|---|
| Token bound covers recorded synthetic requests (AC-M11-07) | 57 of 57 |
| AI finding matching across three identical runs (AC-M11-11, registered) | mean Jaccard 0.895 (≥ 0.80): met |
| Swift/Objective-C rules on an independent held-out set (AC-M11-14, registered) | 26/29 (< 90 %) and 1 hardened finding: **not met** |
| Native runtime on the synthetic menu-bar app in a real I3 VM (AC-M11-17) | 6 of 6 planted conditions confirmed; none on the hardened twin; clones verified removed |
| Idle CPU / memory, event latency, crash reconciliation (AC-M11-21) | 0.20 % / 92.6 MiB; p95 0.478 s; 0.71 s: met |

Not in 1.1.0: model-directed dynamic proposals, native exploit validation, GUI automation, fuzzing campaigns, live
Claude Code integration, Linux and Windows. See [Limitations](limitations.md).

## Upgrade

Install the new wheel over the old one (`uv tool install --force --python 3.14 …`). The database migrates to
schema 9 automatically and keeps a backup ([Upgrade and uninstall](upgrade-uninstall.md)).

---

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
