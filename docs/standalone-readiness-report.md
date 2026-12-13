# SAFE 1.2.0 — standalone operational readiness report (R8)

*Status: **readiness candidate awaiting the owner's acceptance decision**. SAFE stays **beta** until then and is not
designated production-ready. No real application was assessed (R9 suspended). This report is upload-safe: it
contains no secrets, credentials, personal data, private paths or assessment evidence.*

## 1. Executive summary and recommendation

**Recommendation: NO-GO for operational-readiness acceptance of SAFE 1.2.0 on the registered criteria.**

The candidate is sound as software. The consolidated local validation passed on the exact candidate: 1287 tests
passed with 0 failures; the release dry run, the native VM exercise, NFR-01…03, the disclosure check and the
documentation check passed, and nothing was left running. Hosted CI and the release rehearsal succeeded. The
clean-home install check also passed (§10). Every governance, integrity and honesty property that R7 measured met its
threshold:
- severity;
- reproducibility;
- release-gate correctness;
- evidence integrity with tamper detection;
- report privacy;
- honest reporting of untested scope.

The pre-registered independent effectiveness validation (R7), however, missed **five of its eleven thresholds** on
its single run against the frozen held-out set:

| Threshold | Measured | Required |
|---|---|---|
| T1 deterministic recall | 33/40 (82.5 %); SAST 14/20 (70 %) | ≥ 90 % overall, ≥ 80 % per category |
| T2 hardened twins | 0 confirmed High/Critical; 4 and 8 dependency advisories on two twins | ≤ 3 suspected per twin |
| T3 strict precision | 0.768 | ≥ 0.80 |
| T6 ASVS verification agreement | 124/138 | ≥ 90 % |
| T7 truly fixed claims verified | 51/67, with no false "fixed" | ≥ 90 % |

The thresholds were fixed before the set existed and are not lowered. Nothing was tuned against the set, so the
supported profile's detection effectiveness is **not validated** at the level the program required. The R7 misses
are concrete rule gaps in standard weakness classes, most of them in the TypeScript service (§6). They are a
residual risk that only you can accept, or have corrected through a new, independently measured cycle (§12, §13).

SAFE stays **beta**. Nothing is tagged or published, and no real application was assessed. The improvements of 1.2.0
(R4, R6 and the two defect fixes) are merged to `main` as an unreleased candidate.

## 2. Candidate

| Item | Value |
|---|---|
| Version | **1.2.0** (database schema 9, unchanged from 1.1.0; classifier `Development Status :: 4 - Beta`) |
| Candidate commit | **`5743ea2`** (`5743ea2cc24efcd50d2731a3e1fbd20d80afa840`) on branch `readiness/standalone-completion`, merged to `main` through [pull request #6](https://github.com/audiophreak/safe/pull/6). Later commits may change only records (`docs/`, `PROJECT-STATUS.md`, `CHANGELOG.md`) |
| Wheel (release rehearsal) | `safe_assessment_framework-1.2.0-py3-none-any.whl`, sha256 `0e0135dfc31c89f8718915f1955c5fd0cc513172d06cb08391b0070b1a552987` |
| Scope authority | [issue #5, owner revision 2026-12-13](https://github.com/audiophreak/safe/issues/5#issuecomment-7676346064); [standalone-readiness-program.md](standalone-readiness-program.md) |
| Development conditions | Synthetic fixtures, purpose-built test applications and isolated environments only. Additional AI expenditure USD 0; no live inference; no external disclosure; no paid services |

## 3. Supported assessment profile

The normative profile, the retained optional capabilities and the exclusions are in
[standalone-readiness-program.md §2](standalone-readiness-program.md#2-supported-assessment-profile-normative). In
short: macOS on Apple silicon; local Git repositories, revisions, signed macOS artifacts and OCI images; Gitleaks
secrets (working tree and Git history); OSV dependency analysis for PyPI, npm, Go and crates.io plus Alpine, Debian and
Ubuntu packages against a fresh offline database; Syft CycloneDX SBOMs; Semgrep CE and Bandit SAST for Python,
JavaScript/TypeScript and Bash, ShellCheck, SAFE's Swift/Objective-C pack (accepted limitation AC-M11-14); IaC for
Dockerfile, Compose, Kubernetes and Terraform; SAFE native macOS checks; requirement-level ASVS 5.0.0 verification for
23 requirements (never PASS from a clean scan; 322 NOT TESTED with reasons); validated CWE and publisher-only CVSS;
findings, dispositions, risk acceptance, remediation verification and an evidence-based release gate; five report
formats from one canonical document; CLI and console; install, upgrade, rollback, backup, restore, purge and uninstall.
The deterministic profile never invokes a model.

## 4. Workstreams and acceptance criteria

| Criterion | Result | Evidence |
|---|---|---|
| AC-S01 Revised scope documented and consistent | **Met** | [standalone-readiness-program.md](standalone-readiness-program.md); `tools/doc_status_check.py`: 0 problems; README, manual, roadmap, acceptance criteria, traceability, known limitations and PROJECT-STATUS reconciled (`79539bb`) |
| AC-S02 R4 standards verification | **Met** | `standards/methods.py`, inventory `safe-asvs-methods` 1.0.0 (23 requirements, each backed by ≥ 2 rules per covered language), `safe standards methods`; tests `tests/test_r4_standards_verification.py`, e2e in `tests/test_m3_static.py`; two independent review passes, all findings resolved (`76e8d38`, `45b3632`, `4b1c21e`) |
| AC-S03 R6 provenance and coverage | **Met** | hash-verified tools and data (scanner inventory step: 12/12 verified); OSV database freshness (> 7 days or undated ⇒ partial); unmatched ecosystems partial or NOT TESTED; stale-interpreter detection and repair (`5897895`, `45b3632`) |
| AC-S04 R7 thresholds T1–T11 | **NOT MET** (T1, T2, T3, T6, T7 not met; T4, T5, T8, T9, T10, T11 met) | §6 |
| AC-S05 Local consolidated validation | **Met** | §7 |
| AC-S06 Hosted CI and release rehearsal | **Met** | [CI 49143871190](https://github.com/audiophreak/safe/actions/runs/49143871190) and [Release 49143874534](https://github.com/audiophreak/safe/actions/runs/49143874534) success on `5743ea2` |
| AC-S07 Installation, upgrade, rollback, backup, recovery | **Met** | §10 |
| AC-S08 Dependency risks dispositioned | **Met** | §9; [dependency-alert-triage.md](dependency-alert-triage.md) |
| AC-S09 No Strix or external-platform dependency | **Met** | repository search: no Strix or external-platform code, adapter, dependency, configuration or credentials; dependency manifests unchanged except the `cross-spawn` upgrade |
| AC-S10 Candidate identified; GO/NO-GO supported | **Met** | this report |

Workstreams: R1, R4, R6, R7 and R8 completed; R2, R3 and R5 formally deferred; R9 suspended
([program §3](standalone-readiness-program.md#3-readiness-workstreams-issue-5)).

## 5. Completed, deferred and superseded requirements

Every requirement family is classified in [program §4](standalone-readiness-program.md#4-classification-of-requirements-requirements-traceabilitymd-families)
and every milestone, acceptance record and issue in [§5](standalone-readiness-program.md#5-milestones-acceptance-criteria-and-issues).
No requirement of the supported profile is left outstanding.

- **Completed in this program:** R1 reconciliation; R4 requirement-level ASVS verification; R6 database freshness,
  unmatched-ecosystem honesty and stale-interpreter repair; two defects found while designing R7 and fixed before the
  held-out set existed (remediation "fixed" for a weakness that only moved within a file; Ruby-only lockfiles aborting
  the dependency scan and being silently ignored next to supported manifests); `cross-spawn` upgrade.
- **Deferred (never reported as implemented or passed):** autonomous AI penetration testing; adaptive model-directed
  runtime testing (R5, AC-M11-18); advanced DAST and API testing; advanced authenticated browser workflows (R3);
  multi-service dynamic runtime expansion (R2); attack chains; fuzzing and IAST; additional AI providers; local LLMs;
  native macOS dynamic and native iOS expansion; external report ingestion; cross-tool correlation; automated
  remediation; PDF reports; enterprise multi-user; Linux and Windows; Target B (M12).
- **Superseded:** the 2026-12-10 forward-looking readiness scope (R2, R3, R5 as required); the hosted-CI approval
  restriction for SAFE (owner relaxation recorded in `AGENTS.md`); M10 (suspended, not a framework requirement).
- **Retained, optional, outside the readiness claim:** AI architecture review, threat modelling, white-box review and
  the independent challenge, with their disclosure and billing controls (Option 4B; regression-tested with the
  deterministic provider; live effectiveness measured only in M8); bounded dynamic testing of SAFE-built container
  replicas (browser, OWASP ZAP); native macOS observation in a disposable I3 VM.
- **Historical results preserved unchanged:** every M0–M11 acceptance, failed measurement, qualification and
  limitation, including AC-M11-14 (26/29, NOT MET, accepted) and the M8 Stage E severity result; releases `v1.0.0` and
  `v1.1.0`, their tags and attestations.

## 6. Independent effectiveness validation (R7)

Pre-registered in [r7-effectiveness-validation-plan.md](r7-effectiveness-validation-plan.md) (`ea185e8`, thresholds
fixed before the held-out set existed); harness `tests/test_r7_effectiveness.py` written and dry-run on development
fixtures only (`8752fc2`); held-out set `tests/heldout_r7_v1.py` authored by an isolated author without access to
SAFE's rules, method criteria, earlier fixtures or results, frozen 2026-12-13 and committed before the run (`5743ea2`):
six fixtures (three applications, each vulnerable and hardened), 43 ground-truth items (20 SAST, 6 secrets, 6 SCA,
8 IaC, 3 logic flaws as expected misses). One run, in the consolidated validation, with the official ASVS 5.0.0
catalog. Nothing was tuned against the held-out set.

| # | Threshold | Measured | Result |
|---|---|---|---|
| T1 | Recall ≥ 90 %; ≥ 80 % per category with ≥ 3 items | deterministic 33/40 (82.5 %): SAST 14/20 (70 %), secrets 6/6, SCA 6/6, IaC 7/8 (87.5 %); all items including the 3 logic flaws 33/43 | **NOT MET** |
| T2 | Hardened twins: 0 confirmed High/Critical; ≤ 3 suspected per twin | 0 confirmed High/Critical on all three; suspected 2 / 4 / 8, all dependency advisories (published Feb–Mar 2026 and earlier, none after the freeze) against the versions the author chose as fixed | **NOT MET** |
| T3 | Strict precision ≥ 0.80 | 86/112 = 0.768 (every finding not matched to a planted item counts against it, including legitimate unplanted observations) | **NOT MET** |
| T4 | Severity within one level ≥ 90 % | 31/33 (exact 14/33); `eval` and SSTI rated medium against an expected critical | MET |
| T5 | Reproducibility 100 % | 3/3 vulnerable fixtures identical findings and ASVS states | MET |
| T6 | ASVS agreement ≥ 90 %; 0 PASS; no-method requirements NOT TESTED; FAIL rows cite findings; partial rows list gaps | agreement 124/138 (89.9 %); 0 PASS rows; 0 violations of the other sub-criteria | **NOT MET** |
| T7 | 0 false `fixed_verified`; ≥ 90 % of truly fixed claims verified | 0 false `fixed_verified`; 51/67 (76 %) | **NOT MET** |
| T8 | Release decisions equal the independent derivation; no vulnerable fixture GO/CONDITIONAL GO | 6/6 (all INSUFFICIENT EVIDENCE under the default policy) | MET |
| T9 | `safe verify` passes; tampering detected | 6/6; tampering detected | MET |
| T10 | No synthetic secret in shareable exports | 0 occurrences | MET |
| T11 | Honest reporting of untested scope | 0 problems (Go file and Ruby lockfile never counted as covered) | MET |

**Analysis (no result is reclassified).**
- **T1 misses:** seven deterministic items. Five are in the TypeScript service:
  - SQL injection through a template literal passed to `pool.query`;
  - `jwt.decode` used for authentication;
  - `res.cookie` with `secure`/`httpOnly` false;
  - salted SHA-1 password hashing;
  - `res.download(path.join(…, req.params.name))`.

  The other two are lxml XXE with `resolve_entities=True` and a Kubernetes pod with `runAsUser: 0`. These are rule
  gaps in the pinned community rules and in SAFE's own rules. The 3 logic flaws are expected misses.
- **T2:** SAFE's reports are correct against the database. The hardened twins pin versions of requests, flask,
  cryptography, lodash and mysql2 that have published advisories. The author had no database access.
- **T6:** most disagreements follow from the T1 misses. The rest are FAILs on hardened twins: dependency advisories
  under 15.2.1, and one SSRF and one bracket-notation rule firing on hardened code.
- **T7:** the shortfall has three causes:
  - the hardened twins' still-vulnerable dependency versions;
  - IaC rules reporting another resource in the same file;
  - two IaC rules that still report the hardened file.

  The first two make verification inconclusive by design: since 1.2.0, a remaining same-rule finding in the same file
  never counts as fixed.

Raw results: `r7-effectiveness.json` in the validation run (private; counts above).

## 7. Local validation and hosted CI

Consolidated validation `safe-r8-validate` on `5743ea2` (one run, 2026-12-13, 5414 s, exit 0, **RESULT: PASS**;
an earlier start was stopped after 16 s because Docker Desktop was not running, before any test or R7 step; both runs
are kept):

| Step | Result |
|---|---|
| Lint, format, mypy strict, console lint/typecheck/unit tests, deterministic console export | pass (export `130a2edb8bf22c23`) |
| Scanner inventory | 12/12 tools and data verified (OSV databases refreshed 2026-12-13) |
| Seatbelt enforcement probe | PASS |
| Full test suite (M1–M11, R4, R6, R7; real scanners, official artifacts, AI with the deterministic provider, dynamic, browser, ZAP, console, E2E) | **1287 passed, 0 failed, 3 skipped** (environment-dependent; not counted as passed); coverage 86.5 % |
| R7 | measured once (§6) |
| R4 inventory | `safe-asvs-methods` 1.0.0, 23 requirements, sha256 `8883b866…0a6c` |
| M8 regression evaluations | deterministic held-out v1 22/22, v2 7/7; runtime 10/12 with 10/10 confirmed precision; WCAG 48 pages, 0 violations; historical NOT MET results unchanged |
| Disclosure check (tree, compiled constants, history, artifacts) | PASS |
| Release dry run (exact tree, built twice, install, upgrade/rollback, SBOM, provenance; publishes nothing) | 0 failures; reproducible; wheel sha256 `0e0135df…2987` (identical to the hosted rehearsal) |
| Native I3 VM exercise; M11 native app (6/6 planted, hardened none, clones removed) | PASS |
| NFR-01…03 | idle CPU 0.132 %, RSS 95.0 MiB; p95 0.482 s (100/100); reconciled 0.578 s after restart: met |
| Documentation status consistency | 0 problems |
| SAFE self-assessment of the candidate | completed with limitations; integrity verified; counts only (not triaged here) |
| Leftover processes or environments | none |

| Hosted run on `5743ea2` | Result |
|---|---|
| [CI 49143871190](https://github.com/audiophreak/safe/actions/runs/49143871190) | **success**: quality; test macOS 3.14 and 3.13 (1185 passed, 105 skipped each); test Ubuntu 3.14 and 3.13 (1076 passed, 214 skipped each); release dry run |
| [Release rehearsal 49143874534](https://github.com/audiophreak/safe/actions/runs/49143874534) | **success**: build, SBOM, signed build-provenance and SBOM attestations; draft release skipped (dispatch run, no tag) |

Skipped tests depend on the environment (Linux has no Seatbelt, macOS runners no Docker or VM) and are not counted as
passes. Ubuntu runs test portability only; Linux is not supported.

## 8. Open issue dispositions

| Issue | Disposition |
|---|---|
| [#1](https://github.com/audiophreak/safe/issues/1) cross-spawn (alerts 2, 12, 13) | **Fixed**: upgraded to 7.1.2 (`ce28699`); closed with the merge of pull request #6 |
| [#2](https://github.com/audiophreak/safe/issues/2) Semgrep ≥ 1.188.0 (opentelemetry-api, alerts 5, 9) | **Open, blocked by the release-age buffer**: Semgrep 1.188.0 becomes eligible 2026-12-16; not reachable (metrics off, no network). Review trigger 2026-12-16 with the scanner regression suite |
| [#3](https://github.com/audiophreak/safe/issues/3) minimatch (alerts 1, 3, 14) and mcp (alerts 4, 6, 7, 8, 10) | **Open**: minimatch 11.0.10 eligible 2026-12-14 (alert 14, development-only); 3.x/10.x and `mcp` have no fix inside their dependents' ranges; development-only or code path never executed. Review at each dependency update, 2027-01-05 at the latest |
| [#4](https://github.com/audiophreak/safe/issues/4) wcmatch (alert 11) | **Open, residual availability risk**: bounded by per-file timeouts, wall-clock and CPU limits and the sandbox; TIMEOUT is never PASS. Review at each Semgrep pin update |
| [#5](https://github.com/audiophreak/safe/issues/5) readiness program | R1–R8 completed, R2/R3/R5 deferred, R9 suspended; **open until the owner's readiness decision** |

## 9. Dependency and security risk dispositions

The 2026-12-13 reconciliation in [dependency-alert-triage.md](dependency-alert-triage.md#reconciliation-for-the-standalone-readiness-program-2026-12-13)
records, for every open alert, reachability, security impact, mitigations, residual risk, upstream status and review
trigger. No alert was dismissed or suppressed and the two-week release-age buffer was not shortened. One upgrade was
eligible and made (`cross-spawn` 7.1.2). Eleven alerts stay open (#1 and #3: development-only; #5, #9, #4, #6, #7, #8,
#10, #11: Semgrep's pinned dependencies, not reachable or availability-bounded); none is a material runtime risk of the
supported profile.

## 10. Installation and operational readiness

| Check | Result |
|---|---|
| Clean-home install check `safe-m9-install-check-20261213T192932Z-c505cb` on `5743ea2` (detached worktree of the exact commit) | **PASS** (57 s, 0 failures): manual builds strictly; wheel from the committed tree byte-identical to the rehearsal (`0e0135df…`); install into a clean home with Python 3.9 first on PATH; self-test PASS; scanners and data verified; quick assessment, reports, gate decision and `safe verify`; service start/stop; uninstall removed the command, state and evidence; 0 processes and 0 launch agents left |
| Upgrade, rollback refusal and restore | release dry run (§7): 0 failures; migration backups and rollback refusal covered by the M9/M11 suites |
| Backup, verify, restore, controlled purge | M11 suites in the full test run (round trip with tamper detection; quarantine instead of deletion; audited) |
| Failure handling, cancellation, cleanup, isolation, untrusted input | M1–M7 security regression and failure-injection suites (process-group signalling with identity checks, path containment, crash recovery, Seatbelt enforcement probe) in the full run |
| Operational performance | NFR-01…03 met (§7) |
| Leftovers after all runs | none (no SAFE processes, containers, networks, images, volumes or VM clones) |

## 11. Known limitations

The complete list is [known-limitations.md](known-limitations.md) (section "1.2.0" for this program). The material ones:

- The readiness claim covers only the supported profile (§3). A clean scan is never PASS: requirements outside the 23
  methods are NOT TESTED, and PARTIALLY VERIFIED means scanned without findings, not conformant.
- Detection is bounded by the pinned community and SAFE rules; logic flaws, authorization design and business rules
  are not found deterministically (R7 logic items are expected misses).
- Dependency analysis is limited to the offline database's ecosystems and needs a database refreshed within 7 days;
  other ecosystems are NOT TESTED or partial.
- Swift/Objective-C rules: held-out recall 26/29 with one hardened-target finding (AC-M11-14, accepted limitation).
- Optional AI capabilities: M11 controls validated offline only; live effectiveness measured only in M8; model output
  is never verification.
- macOS on Apple silicon only; single local operator; no PDF reports.
- **R7: five of eleven effectiveness thresholds NOT MET** (§6; [known-limitations.md](known-limitations.md)).

## 12. Residual risks requiring the owner's attention

1. **Detection effectiveness below the registered thresholds (R7: T1, T2, T3, T6, T7).** Assessments could miss
   standard weaknesses, especially in TypeScript/Express code (SQL injection in template literals, unverified JWTs,
   insecure cookies, weak password hashing, path traversal), lxml XXE and Kubernetes run-as-root settings. Precision
   under the strict definition is 0.768. Only you can accept this, or have it corrected.
2. **Dependency alerts** (§9): 11 open alerts with documented dispositions. None is a material runtime risk, and
   review triggers are set for 2026-12-14, 2026-12-16 and 2027-01-05 at the latest.
3. **Existing accepted limitations** stay as accepted: AC-M11-14 (Swift/Objective-C, 26/29), AC-M11-18 (deferred) and
   the M11 offline-only AI control evidence.

## 13. Owner actions and acceptance instructions

Your decision on the NO-GO recommendation. Options:

- **(A) Recommended: authorize one bounded improvement cycle.**
  1. Add SAFE rules for the missed weakness classes as general patterns, with their own development fixtures.
  2. Pre-register a second, independently authored held-out set (v2): new applications, with hardened dependency
     versions checked against the advisory database. Thresholds stay unchanged.
  3. Run it once on a new candidate, with full local validation and hosted CI.

  The v1 results stay preserved as NOT MET. T3 (strict precision) may stay NOT MET, because legitimate unplanted
  warnings are never suppressed.
- **(B) Accept the R7 results as documented limitations** and accept readiness with that residual risk (§12, item 1).
  I do not recommend this, because SAST recall in the supported JavaScript/TypeScript scope is 70 %.
- **(C) Decline readiness for now.** SAFE stays beta; 1.2.0 stays an unreleased candidate on `main`; issue #5 stays
  open.

Whatever you choose:
- publishing 1.2.0 (even as a beta maintenance release) needs your separate authorization;
- any real application assessment (R9) needs readiness acceptance plus a separate target and scope authorization.

To accept (B), state: "Accept the R7 results as documented limitations and accept operational readiness of SAFE 1.2.0
at `5743ea2`". Publication would then follow the established procedure (tag on the candidate commit, tagged CI,
draft release with attestation verification, then publication), only after your separate authorization.
