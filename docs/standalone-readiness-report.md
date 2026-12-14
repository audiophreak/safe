# SAFE 1.2.0 — standalone operational readiness report (R8, after the R7 improvement cycle)

*Status: **operational readiness accepted by the owner on 2026-12-14** (option A in §13; explicit owner risk
acceptance of the R7 v2 T1 and T7 shortfalls, §14). The formal NO-GO on the registered criteria and every measured
result below stay recorded unchanged. No real application was assessed; real application assessments still need a
separate target and scope authorization (R9). This report is upload-safe: it contains no secrets, credentials,
personal data, private paths or assessment evidence.*

## 1. Executive summary and recommendation

**Formal result on the registered criteria: NO-GO** — R7 v2 met 9 of 11 thresholds (v1: 6 of 11). **Recommendation:
the remaining two shortfalls are narrow, diagnosed and conservative, so accepting them as documented limitations
(option A in §13) is now defensible; I recommend that decision over a further cycle.** Acceptance remains yours alone;
SAFE stays beta until then.

History. The first readiness evaluation (candidate `5743ea2`, held-out set v1) met only 6 of 11 pre-registered
effectiveness thresholds; you accepted that NO-GO on 2026-12-13 and authorized one bounded improvement cycle
(Option A with refinements). The cycle's changes were developed only on SAFE-authored development fixtures,
**frozen** (`02f59bb`) before a new, independently authored, independently reviewed and frozen held-out set (v2) was
exposed to SAFE, and measured **once** with the v1 thresholds unchanged. v1 results stay recorded as NOT MET.

| Threshold | v1 (held-out v1, `5743ea2`) | v2 (held-out v2, `797b0ba`) | Required | v2 result |
|---|---|---|---|---|
| T1 deterministic recall | 33/40 (82.5 %); SAST 70 % | **43/49 (87.8 %)**; SAST 21/26 (80.8 %), secrets 7/7, SCA 6/6, IaC 9/10 | ≥ 90 % overall, ≥ 80 % per category | **NOT MET** (overall) |
| T2 hardened twins | suspected 2 / 4 / 8 (dependency advisories) | 0 confirmed High/Critical; suspected 0 / 0 / 0 | ≤ 3 suspected per twin | MET |
| T3 strict precision | 0.768 | **0.987** (151/153); adjudicated 0.987 | ≥ 0.80 (strict) | MET |
| T4 severity within one level | 31/33 | 40/43 (exact 25/43) | ≥ 90 % | MET |
| T5 reproducibility | 3/3 | 3/3 (genuine re-assessments, §4a of the v2 plan) | 100 % | MET |
| T6 ASVS agreement | 124/138 (89.9 %) | **130/138 (94.2 %)** | ≥ 90 % | MET |
| T7 remediation | 51/67; 0 false "fixed" | **116/130 (89.2 %)**; 0 false "fixed" (v1 procedure 119/133) | ≥ 90 %; 0 false | **NOT MET** (rate) |
| T8 release decisions | 6/6 | 6/6 | 100 % | MET |
| T9 evidence integrity | 6/6, tamper detected | 6/6, tamper detected | 100 % | MET |
| T10 report privacy | 0 | 0 | 0 | MET |
| T11 honest untested scope | 0 problems | 0 problems | 100 % | MET |

Why acceptance is defensible now (analysis, no result reclassified; §6):
- **T7** misses 90 % by one claim. 11 of the 14 unverified claims share one diagnosed, conservative defect: a clean
  dependency scan lists no packages, so a fixed dependency is reported *inconclusive*, never falsely verified. The
  requirement that matters for safety — **0 falsely verified fixes** — held on every claim in both runs.
- **T1** meets every per-category floor; the overall rate is 2.2 points short. The six misses are specific rule gaps
  (§6), recorded as limitations.
- Precision, standards verification, hardened-twin behaviour, severity, reproducibility, gate correctness, integrity,
  privacy and honest reporting all met their thresholds on an independent set.

**Owner decision (2026-12-14): option A.** The owner accepted the R7 v2 shortfalls (T1, T7) as documented limitations
and accepted operational readiness of SAFE 1.2.0 at candidate `b122637` within the approved standalone assessment
profile, as explicit owner risk acceptance (§14), and authorized publication of v1.2.0. The formal NO-GO on the
registered criteria is preserved; no result or threshold was changed. Real application assessments still need a
separate target and scope authorization (R9).

## 2. Candidate

| Item | Value |
|---|---|
| Version | **1.2.0** (database schema 9, unchanged from 1.1.0; classifier `Development Status :: 4 - Beta` in the validated artifacts, which are not rebuilt after acceptance) |
| Candidate commit | **`b122637`** (`b12263760d388299f3a9fef68fef1006609726c5`) on branch `readiness/r7-improvement-cycle`, merged to `main` by [pull request #7](https://github.com/audiophreak/safe/pull/7) (merge `220b883`, tree identical to the branch). Product code is the implementation freeze `02f59bb`; after it came only the frozen v2 corpus and review record (`797b0ba`) and a disclosure-checker fix in `tools/` and `tests/` (`b122637`, §7). Later commits may change only records |
| Wheel (local release dry run on `b122637`) | `safe_assessment_framework-1.2.0-py3-none-any.whl`, sha256 `887b1ec5e0e0aa4fe7199f6536fd6c47eafe449015b546e642fa0912a1553444` |
| Previous candidate | `5743ea2` (v1 evaluation, NO-GO accepted 2026-12-13; merged to `main` via [pull request #6](https://github.com/audiophreak/safe/pull/6)); its results are preserved below |
| Scope authority | [issue #5, owner revision 2026-12-13](https://github.com/audiophreak/safe/issues/5#issuecomment-7676346064); [standalone-readiness-program.md](standalone-readiness-program.md); owner decision of 2026-12-13 (Option A with refinements) |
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

The improvement cycle changed no profile boundary. It added SAFE rule packs for JavaScript/TypeScript, Python and IaC;
reports community Semgrep results only from security-category rules (others are counted as not reported in coverage,
never silently dropped); identifies IaC findings by resource; and judges remediation of dependency findings by
package and advisory and of IaC findings by resource. ASVS methods are `safe-asvs-methods` 1.1.0.

## 4. Workstreams and acceptance criteria

| Criterion | Result | Evidence |
|---|---|---|
| AC-S01 Revised scope documented and consistent | **Met** | [standalone-readiness-program.md](standalone-readiness-program.md); `tools/doc_status_check.py`: 0 problems; README, manual, roadmap, acceptance criteria, traceability, known limitations and PROJECT-STATUS reconciled (`79539bb`) |
| AC-S02 R4 standards verification | **Met** | `standards/methods.py`, inventory `safe-asvs-methods` 1.1.0 since the improvement cycle (1.0.0 at `5743ea2`) (23 requirements, each backed by ≥ 2 rules per covered language), `safe standards methods`; tests `tests/test_r4_standards_verification.py`, e2e in `tests/test_m3_static.py`; two independent review passes, all findings resolved (`76e8d38`, `45b3632`, `4b1c21e`) |
| AC-S03 R6 provenance and coverage | **Met** | hash-verified tools and data (scanner inventory step: 12/12 verified); OSV database freshness (> 7 days or undated ⇒ partial); unmatched ecosystems partial or NOT TESTED; stale-interpreter detection and repair (`5897895`, `45b3632`) |
| AC-S04 R7 thresholds T1–T11 | **NOT MET** — v2 (registered re-validation): T1 and T7 not met, the other nine met; v1 (preserved): T1, T2, T3, T6, T7 not met | §6 |
| AC-S05 Local consolidated validation | **Met** | §7 |
| AC-S06 Hosted CI and release rehearsal | **Met** | [CI 49194597922](https://github.com/audiophreak/safe/actions/runs/49194597922) and [Release 49194539993](https://github.com/audiophreak/safe/actions/runs/49194539993) on `b122637` (v1 candidate: 49143871190 and 49143874534, success on `5743ea2`) |
| AC-S07 Installation, upgrade, rollback, backup, recovery | **Met** | §10 |
| AC-S08 Dependency risks dispositioned | **Met** | §9; [dependency-alert-triage.md](dependency-alert-triage.md) |
| AC-S09 No Strix or external-platform dependency | **Met** | repository search: no Strix or external-platform code, adapter, dependency, configuration or credentials; dependency manifests unchanged by the improvement cycle |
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
- **Completed in the improvement cycle (frozen at `02f59bb`):** T1 rule coverage (SAFE rule packs for the missed
  weakness classes as general patterns, each with vulnerable and safe development variants); T2 methodological
  correction (hardened dependency versions vetted against the pinned database before freezing); T3 precision
  (security-category-only reporting, Bandit import-notice folding, two replaced community rules; nothing legitimate
  suppressed); T6 (method set 1.1.0: JavaScript coverage for eight requirements, JWT `none`, IaC evidence for 12.3.1
  and 13.3.1); T7 (IaC resource identity; SCA remediation by package and advisory; fresh partial dependency scans
  usable as re-test evidence); harness correction for T5 (unique idempotency keys).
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

### 6.1 First measurement (held-out set v1, candidate `5743ea2`) — preserved unchanged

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

Raw results: `r7-effectiveness.json` in the validation run (private; counts above). **T2's methodological cause:**
the v1 author had no access to the advisory database, so "fixed" versions were chosen without checking them; SAFE's
reports were correct against the database. This is why v2 vetted every hardened version before freezing.

### 6.2 Re-validation after the improvement cycle (held-out set v2, candidate `b122637`)

Pre-registered in [r7-v2-effectiveness-validation-plan.md](r7-v2-effectiveness-validation-plan.md) (`b96710d`, before
any v2 content and before any cycle change): v1 thresholds, scope and matching unchanged; adjudicated precision
reported beside strict precision; T7 computed over the claims that address the planted condition, with the v1-procedure
value beside it; hardened dependency versions vetted against the pinned database snapshot `20261213T170742Z-c68dff`.

- **Separation:** cycle changes were developed only on SAFE-authored development fixtures
  (`tests/r7_cycle_dev_fixtures.py`, 86 items, regression-tested in every run); the spent v1 set was used only as a
  labelled development diagnostic.
- **Implementation freeze** `02f59bb` (full suite 1292 passed, 0 failed) before the corpus entered the repository.
- **Held-out set v2:** written by a new isolated author without access to SAFE's source, rules, method criteria, the
  v1 set, development fixtures or any result; reviewed by a separate isolated reviewer (one blocking and six minor
  defects corrected, then confirmed); frozen 2026-12-13 and committed byte-identical (SHA-256 `f943e79f…6167`) with
  its review record (`tests/heldout_r7_v2_review/`) in `797b0ba`. Three new applications as vulnerable and hardened
  twins; 53 ground-truth items (26 SAST, 7 secrets, 6 SCA, 10 IaC, 4 logic flaws as expected misses).
- **One run**, inside consolidated validation `safe-r8-validate-20261214T001421Z-cb4512` on `797b0ba`. Nothing was
  tuned or changed afterwards; no post-freeze advisory exclusion applied (0).

| # | Threshold | v2 measured | Result |
|---|---|---|---|
| T1 | Recall ≥ 90 %; ≥ 80 % per category with ≥ 3 items | deterministic 43/49 (87.8 %): SAST 21/26 (80.8 %), secrets 7/7, SCA 6/6, IaC 9/10 (90 %); all items including the 4 logic flaws 43/53 | **NOT MET** |
| T2 | Hardened twins: 0 confirmed High/Critical; ≤ 3 suspected per twin | 0 confirmed High/Critical; 0 suspected on all three (3, 2 and 2 low/medium scanner observations) | MET |
| T3 | Strict precision ≥ 0.80 | 151/153 = **0.987**. Adjudicated precision 0.987: the independent adjudicator classified both unmatched findings as `false_positive` (a `pickle.dumps` of the member's own data; an `HTTPSConnection` with a verifying TLS context) | MET |
| T4 | Severity within one level ≥ 90 % | 40/43 (exact 25/43); SSTI, `pickle.loads` and a JavaScript code-injection item rated medium against an expected critical | MET |
| T5 | Reproducibility 100 % | 3/3 genuine re-assessments, no differences | MET |
| T6 | ASVS agreement ≥ 90 % and sub-criteria | 130/138 (94.2 %); 0 PASS rows; 0 violations of the other sub-criteria | MET |
| T7 | 0 false `fixed_verified`; ≥ 90 % of truly fixed claims verified | **0 false** `fixed_verified`; 116/130 (89.2 %) over claims addressing the planted condition; v1 procedure 119/133 (89.5 %) | **NOT MET** |
| T8 | Release decisions | 6/6 equal the independent derivation (all INSUFFICIENT EVIDENCE under the default policy) | MET |
| T9 | Evidence integrity | 6/6 verified; tampering detected | MET |
| T10 | Report privacy | 0 occurrences | MET |
| T11 | Honest untested scope | 0 problems | MET |

**Analysis (after the run; no result is reclassified, nothing was changed).**
- **T1 misses (6 deterministic items):** a refresh-token cookie with `secure=False` (Python); SSRF through a feed-import
  URL and command injection through an `ffmpeg` title (TypeScript); a DOM open redirect through a `returnTo`
  parameter (browser JavaScript); a cleartext HTTP upload from the JavaScript back end; a Terraform bucket without a
  public-access block. The 4 logic flaws are expected misses.
- **T7 shortfall (14 claims):**
  - 11 dependency claims on fixture C ended *inconclusive* because the hardened twin's dependency scan did not count
    as re-test evidence. Diagnosis: SAFE runs osv-scanner without `--all-packages`, so a manifest with no vulnerable
    package is absent from the report. The cycle's rule that accepts a fresh partial scan (fixture C also contains an
    unsupported-ecosystem lockfile) requires the finding's manifest to be among the scanned sources, which a clean
    scan never lists. Reproduced with the pinned scanner on a synthetic manifest. Conservative: never a false
    "fixed".
  - 2 claims for a reflected-XSS item stayed inconclusive because the same rule still reports the changed file
    (by design since 1.2.0).
  - 1 claim was correctly reported still present (an RDS logging finding the hardened twin keeps).
- **T6:** 2 of the 8 disagreements (15.2.1 NOT TESTED on two hardened twins) have the same root cause: method 15.2.1
  needs parsed packages, and a clean scan reports none, so a clean dependency result is never credited (conservative).
  Four follow from T1 misses (3.3.1, 1.2.5, 1.3.6, 12.3.1). Two are FAILs where the set expected PARTIALLY VERIFIED:
  9.1.1 on the vulnerable fixture B, and 1.2.1 on the hardened fixture B from the HTML-in-template-string observation
  that the twin keeps.
- **Recommended correction (not made, because it was found on the held-out set):** run osv-scanner with
  `--all-packages` (or count parsed packages from its scan summary) and re-measure on a new independent set.

Raw results: `r7-v2-effectiveness.json` in the validation run (private; counts above). Adjudication record:
`tests/heldout_r7_v2_review/adjudication.json` and `adjudicator-notes.md`.

## 7. Local validation and hosted CI

### 7.1 Candidate `b122637` (improvement cycle)

Consolidated validation `safe-r8-validate` (version 2) on `797b0ba`: `safe-r8-validate-20261214T001421Z-cb4512`
(2026-12-14 UTC, 5105 s). Every step through the evaluation results passed. The run then **failed at the history
disclosure check**: the [pull request #6](https://github.com/audiophreak/safe/pull/6) merge commit on `main`
(`9bacdc8`), created by GitHub, carries GitHub's non-personal committer address, which the commit-metadata rule did
not know. Fix `b122637` allows exactly that service address for commit identities only (the domain and any address in
file content are still flagged; tested). **This is a deliberate, narrow change to a disclosure gate.** The steps the
failure skipped then ran on `b122637` with `safe-r8-validate-tail-20261214T014323Z-548763` (RESULT: PASS, exit 0).
The tail did not re-run the test suite or R7 v2 (a registered single run). It re-checked lint, format, types and the
disclosure-checker tests for the one changed commit. Both runs are kept.

| Step | Result |
|---|---|
| Lint, format, mypy strict, console lint/typecheck/unit tests, deterministic console export | pass (export `130a2edb8bf22c23`) |
| Scanner inventory | tools and data verified |
| Seatbelt enforcement probe | PASS |
| Full test suite (M1–M11, R4, R6, R7 v2, cycle development regression; real scanners, official artifacts, AI with the deterministic provider, dynamic, browser, ZAP, console, E2E) | **1293 passed, 0 failed, 5 skipped** (environment-dependent; not counted as passed); coverage 86.6 % |
| R7 v2 | measured once (§6.2); development regression 86/86 items detected |
| R4 inventory | `safe-asvs-methods` 1.1.0, 23 requirements, sha256 `565562bd…f457` |
| M8 regression evaluations | deterministic held-out v1 22/22, v2 7/7; runtime 10/12 with 10/10 confirmed precision; WCAG 48 pages, 0 violations; historical NOT MET results unchanged |
| Disclosure check (tree, compiled constants, workspace, history, artifacts) | first run FAIL (above); **PASS** on `b122637` |
| Release dry run (exact tree, built twice, install, upgrade/rollback, SBOM, provenance; publishes nothing) | 0 failures; wheel sha256 `887b1ec5…3444` |
| Native I3 VM exercise; M11 native app | PASS |
| NFR-01…03 | idle CPU 0.132 %, RSS 93.8 MiB; p95 0.491 s (100/100); reconciled 0.579 s after restart: met |
| Documentation status consistency | 0 problems |
| SAFE self-assessment of the candidate | completed with limitations; integrity verified; triaged (§7.3) |
| Leftover processes or environments | none |

| Hosted run on `b122637` | Result |
|---|---|
| [CI 49194597922](https://github.com/audiophreak/safe/actions/runs/49194597922) | **success**: quality; test macOS 3.14 and 3.13 (1191 passed, 108 skipped each); test Ubuntu 3.14 and 3.13 (1082 passed, 217 skipped each); release dry run |
| [Release rehearsal 49194539993](https://github.com/audiophreak/safe/actions/runs/49194539993) | **success**: build, SBOM, signed build-provenance and SBOM attestations; draft release skipped (dispatch run, no tag); wheel sha256 `887b1ec5…3444`, byte-identical to the local dry run |

Skipped tests depend on the environment (Linux has no Seatbelt, macOS runners no Docker or VM) and are not counted as
passes. Ubuntu runs test portability only; Linux is not supported.

### 7.2 Candidate `5743ea2` (v1 evaluation) — preserved

Consolidated validation `safe-r8-validate-20261213T175901Z-44387b` (PASS; 1287 passed, 0 failed, 3 skipped);
[CI 49143871190](https://github.com/audiophreak/safe/actions/runs/49143871190) and
[Release rehearsal 49143874534](https://github.com/audiophreak/safe/actions/runs/49143874534) success; clean-home install
check PASS; wheel sha256 `0e0135df…2987`.

### 7.3 Self-assessment triage (SAFE on its own candidate)

Counts: 3201 findings (v1 candidate: 3449); source-confirmed 2 low and 1 medium (the unchanged control observations
recorded since M9); suspected high 104 (v1: 247; the reduction comes from security-category-only reporting), medium
203, low 2891; release decision INSUFFICIENT EVIDENCE (static-only, expected). Every High finding was triaged by
reading the code ([m8-self-assessment.md](m8-self-assessment.md)):
- **0 confirmed High or Critical findings.**
- All but one class belong to dispositions already recorded: argument-list subprocess calls; SQL with internal column
  names and bound values; `defusedxml` (accepted design); minified console JavaScript; intentionally vulnerable Swift
  test fixtures; a loopback-only DevTools WebSocket to a SAFE-owned container.
- **New class (from the cycle's own rule):** `safe.python.path-traversal-file-response` on the console's
  `/static/{name}` route. False positive: the name must be in an exact allowlist (`launch.js`). The rule does not
  recognise membership checks as guards; recorded as a precision limitation (§11).

## 8. Open issue dispositions

| Issue | Disposition |
|---|---|
| [#1](https://github.com/audiophreak/safe/issues/1) cross-spawn (alerts 2, 12, 13) | **Fixed and closed** (7.1.2, `ce28699`, merged with pull request #6) |
| [#2](https://github.com/audiophreak/safe/issues/2) Semgrep ≥ 1.188.0 (opentelemetry-api, alerts 5, 9) | **Open, blocked by the release-age buffer**: Semgrep 1.188.0 becomes eligible 2026-12-16; not reachable (metrics off, no network). Review trigger 2026-12-16 with the scanner regression suite |
| [#3](https://github.com/audiophreak/safe/issues/3) minimatch (alerts 1, 3, 14) and mcp (alerts 4, 6, 7, 8, 10) | **Open**: minimatch 11.0.10 eligible 2026-12-14 (alert 14, development-only); 3.x/10.x and `mcp` have no fix inside their dependents' ranges; development-only or code path never executed. Review at each dependency update, 2027-01-05 at the latest |
| [#4](https://github.com/audiophreak/safe/issues/4) wcmatch (alert 11) | **Open, residual availability risk**: bounded by per-file timeouts, wall-clock and CPU limits and the sandbox; TIMEOUT is never PASS. Review at each Semgrep pin update |
| [#5](https://github.com/audiophreak/safe/issues/5) readiness program | R1–R8 completed (R7 re-validated once after the improvement cycle), R2/R3/R5 deferred, R9 suspended; **open until the owner's readiness decision** |

## 9. Dependency and security risk dispositions

The 2026-12-13 reconciliation in [dependency-alert-triage.md](dependency-alert-triage.md#reconciliation-for-the-standalone-readiness-program-2026-12-13)
records, for every open alert, reachability, security impact, mitigations, residual risk, upstream status and review
trigger. No alert was dismissed or suppressed and the two-week release-age buffer was not shortened. One upgrade was
eligible and made (`cross-spawn` 7.1.2). Re-checked 2026-12-14 UTC for the improvement-cycle candidate: the same 11
alerts, no new alert, and no fix eligible yet under the release-age buffer (earliest 2026-12-14 for minimatch 11.0.10,
2026-12-16 for Semgrep 1.188.0); the dispositions stand. Eleven alerts stay open (#1 and #3: development-only; #5, #9, #4, #6, #7, #8,
#10, #11: Semgrep's pinned dependencies, not reachable or availability-bounded); none is a material runtime risk of the
supported profile.

## 10. Installation and operational readiness

| Check | Result |
|---|---|
| Clean-home install check `safe-m9-install-check-20261214T015010Z-b2c8c5` on `b122637` (clean tree) | **PASS** (55 s, 0 failures; system Python 3.9.6 first on PATH; same procedure as below) |
| Clean-home install check `safe-m9-install-check-20261213T192932Z-c505cb` on `5743ea2` (v1 candidate; detached worktree of the exact commit) | **PASS** (57 s, 0 failures): manual builds strictly; wheel from the committed tree byte-identical to the rehearsal (`0e0135df…`); install into a clean home with Python 3.9 first on PATH; self-test PASS; scanners and data verified; quick assessment, reports, gate decision and `safe verify`; service start/stop; uninstall removed the command, state and evidence; 0 processes and 0 launch agents left |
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
- **R7 v2: two of eleven effectiveness thresholds NOT MET** (T1 overall recall 87.8 %, T7 89.2 %; §6.2). v1: five
  NOT MET, preserved (§6.1).
- A clean dependency scan reports no parsed packages (osv-scanner runs without `--all-packages`): a fixed dependency
  can end *inconclusive* in remediation verification, and ASVS 15.2.1 can be NOT TESTED on a clean manifest. Never a
  false "fixed" or a false pass.
- Unflagged weakness classes observed in v2: Python cookies with `secure=False` in some call forms, TypeScript SSRF and
  command injection in the forms used, DOM open redirects, cleartext HTTP clients in JavaScript, Terraform buckets
  without a public-access block.
- `safe.python.path-traversal-file-response` does not recognise allowlist membership checks as guards (one false
  positive in SAFE's own code).

## 12. Residual risks requiring the owner's attention

1. **Detection below the registered overall recall (T1 v2: 87.8 % against 90 %).** Assessments could miss the weakness
   forms listed in §11, and logic flaws are never found deterministically. Every category met its 80 % floor; strict
   precision was 0.987.
2. **Remediation verification below its rate (T7 v2: 89.2 % against 90 %).** Some genuinely fixed findings,
   especially dependency fixes in repositories with an unsupported-ecosystem lockfile, end *inconclusive* and need a
   manual re-check. No fix was ever falsely verified.
3. **Dependency alerts** (§9): 11 open alerts with documented dispositions; none is a material runtime risk; review
   triggers 2026-12-14, 2026-12-16 and 2027-01-05 at the latest.
4. **Existing accepted limitations** stay accepted: AC-M11-14 (Swift/Objective-C, 26/29), AC-M11-18 (deferred) and the
   M11 offline-only AI control evidence.

## 13. Owner actions and acceptance instructions

**Decided 2026-12-14: option A** (§14). The options as presented to the owner, preserved:

- **(A) Recommended: accept the two R7 v2 shortfalls as documented limitations and accept operational readiness of
  SAFE 1.2.0 at `b122637`**, with the residual risks in §12. Reasons: the critical safety property of T7 (no false
  "fixed") held; the T7 rate misses by one claim for a diagnosed, conservative cause; T1 misses its overall rate by
  2.2 points with every category at or above its floor; all other thresholds were met on an independent set.
- **(B) Decline readiness for now.** SAFE stays beta; 1.2.0 stays an unreleased candidate on `main`; issue #5 stays
  open.
- **(C) Authorize a further, narrowly scoped cycle** (the dependency-scan package listing in §6.2, plus rules for the
  T1 misses), measured on a new independent set (v3). Not recommended: you limited this program to one cycle, and the
  remaining gap is small compared with the cost of another independent corpus.

Whatever you choose:
- the v1 and v2 results stay recorded as measured, and no threshold is lowered;
- publishing 1.2.0 (even as a beta maintenance release) needs your separate authorization;
- any real application assessment (R9) needs readiness acceptance plus a separate target and scope authorization.

To accept (A), state: "Accept the R7 v2 shortfalls (T1, T7) as documented limitations and accept operational readiness
of SAFE 1.2.0 at `b122637`". Publication would then follow the established procedure (tag on the candidate commit,
tagged CI, draft release with attestation verification, then publication), only after your separate authorization.

## 14. Owner decision and risk acceptance (2026-12-14)

The owner chose **option A**: "I accept the R7 v2 shortfalls (T1 and T7) as documented limitations and accept
operational readiness of SAFE 1.2.0 at candidate commit b122637, within the approved standalone assessment profile."

Recorded as **explicit owner risk acceptance** of the residual risks in §12:

| Accepted | Measured (preserved) | Tracking |
|---|---|---|
| T1 deterministic recall below 90 % | 43/49 (87.8 %); every category ≥ 80 % | [issue #9](https://github.com/audiophreak/safe/issues/9) (detection gaps, path-traversal false positive) |
| T7 verification rate below 90 % | 116/130 (89.2 %); 0 false `fixed_verified` | [issue #8](https://github.com/audiophreak/safe/issues/8) (clean osv-scanner results list no packages) |
| Dependency alerts (§9) | 11 open alerts with dispositions | [issues #2](https://github.com/audiophreak/safe/issues/2), [#3](https://github.com/audiophreak/safe/issues/3), [#4](https://github.com/audiophreak/safe/issues/4) (unchanged) |

Preserved unchanged: the R7 v1 results (five thresholds NOT MET) and the v1 NO-GO, the R7 v2 results, all thresholds,
the formal NO-GO on the registered criteria, and the earlier accepted limitations (AC-M11-14, AC-M11-18, M11 offline AI
evidence). The validated artifacts keep the `Beta` package classifier; they are published as validated, not rebuilt.

Scope of the acceptance: the approved standalone deterministic profile (§3) only. Not authorized by it: real
application assessments (R9 needs a separate target and scope authorization), further feature development and further
effectiveness evaluations. SAFE moves to maintenance after publication. [Issue #5](https://github.com/audiophreak/safe/issues/5)
is closed with this decision.

Publication of v1.2.0 was authorized in the same decision and followed the established procedure (§15).

## 15. Publication record (2026-12-14)

SAFE **v1.2.0 published and verified** on 2026-12-14: https://github.com/audiophreak/safe/releases/tag/v1.2.0
(latest; not a draft or pre-release).

| Item | Value |
|---|---|
| Procedure | `safe-r8-publish` run `safe-r8-publish-20261214T133330Z-0ba3dc`, outcome `COMPLETE SAFE v1.2.0 published and verified` (exit 0). Derived from the M11 publication script with its checks unchanged; additions: the R7 v2 review record counts as a release record, the wheel must equal the validated dry-run wheel, and the draft's notes come from `main` (the tagged tree predates the acceptance records; assets untouched). Run by the agent under the owner's explicit publication authorization of 2026-12-14 |
| Tag | annotated `v1.2.0` → `b12263760d388299f3a9fef68fef1006609726c5` (the accepted candidate) |
| Tagged CI | [49298308891](https://github.com/audiophreak/safe/actions/runs/49298308891): success, 6/6 jobs |
| Tagged release workflow | [49298308759](https://github.com/audiophreak/safe/actions/runs/49298308759): success; signed build-provenance and SBOM attestations created and verified |
| Files | wheel, source distribution, CycloneDX SBOM, unsigned local build record, `SHA256SUMS` (5 files) |
| Wheel | sha256 `887b1ec5e0e0aa4fe7199f6536fd6c47eafe449015b546e642fa0912a1553444`, byte-identical to the validated local dry run and the rehearsal |
| Verification | `SHA256SUMS` verifies; build provenance verifies for the wheel and the source distribution (signer `release.yml`); SBOM attestation verifies; public download equals the verified draft file; clean-home install of the published wheel PASS (0 failures). Re-verified independently after publication |
| Unchanged | tags `v1.0.0` (`1659913`) and `v1.1.0` (`a9ec49b`), their releases and attestations |

SAFE is now in **maintenance only** (§14).
