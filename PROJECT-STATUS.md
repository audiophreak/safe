# SAFE — Project status and progress ledger

SAFE (Security Assessment Framework for Everyone) is an open-source, locally hosted application
security assessment platform. This file is the durable, public-safe ledger that lets any session
resume after context compaction or interruption. Owner-private facts (host specifics, account
details, private targets) are kept outside this repository in `~/SecurityAssessments/planning/`.

## Current state

| Item | Value |
|---|---|
| Current milestone | **M8 — Security assurance and release-readiness validation** (at the readiness gate; **not complete**: live AI validation and the macOS VM await owner decisions) |
| M7 state | **Accepted** 2026-12-03 (M8 assignment) |
| M1 state | **Accepted** 2026-12-02 (exception: hosted CI / Linux validation still pending) |
| M2 state | **Accepted** 2026-12-02; AC-M2-03 closed on the independently executed FIRST reference comparison (the original disputed example and all differential regression tests are preserved) |
| M3 state | **Conditionally accepted** 2026-12-02; AC-M3-11 open only for the owner's review of the 46 SAFE-authored controls (docs/ac-m3-11-owner-review.md) |
| M4 state | **Conditionally accepted** 2026-12-02; open exceptions: AC-M4-01 (live Claude Code validation), AC-M4-08 (real-model recall), D3/D5 (live inference, billing, integration) |
| M5 state | **Conditionally accepted** 2026-12-02 (M6 assignment). AC-M5-02 and AC-M5-20 closed in M6 (browser/ZAP containment, HTTPS identity); AC-M5-06/17 open (no I3 VM; native macOS runtime validation outstanding); R-44 not accepted → mitigated in M6 |
| M6 state | **Conditionally accepted** 2026-12-03, subject to disclosure remediation (done, see M7 ledger) and the outstanding functional requirements AC-M6-01/05/06/08 (met in M7, except UI-02 and the WCAG audit). AC-M6-07 visual acceptance satisfied (owner). R-48 not permanently accepted |
| Next milestone | M9 (not authorized; do not begin; v1.0 not published) |
| Version | `0.1.0.dev1` (unreleased) |
| Naming (D1) | SAFE · `safe` · SAFE Console · distribution `safe-assessment-framework` · import `safe_framework` |
| Licence (D2) | Apache-2.0 |
| Local workspace | `~/Developer/application-security-framework` (migration to `~/Developer/safe` planned, not done) |
| Remote repository | **Public: https://github.com/audiophreak/safe** (created 2026-12-03, owner-authorized). `main` pushed after disclosure remediation and pre-publication review; no tags, no releases |
| Hosted CI | **Green on `1a4e388`** (run 47208688001, 2026-12-03): quality + macOS 3.13/3.14 + Ubuntu 3.13/3.14 pass with explicit environment-dependent skips. Earlier runs found and drove fixes for portability defects, a CI-account disclosure false positive, a supervision defect and two timing-dependent tests (ledger). Linux is not a supported platform |

## Gate approvals

| Milestone | Owner decision | Date |
|---|---|---|
| M0 | Conditionally accepted (independent architecture review); reconciliation and M1 authorized | 2026-12-01 |
| M1 | Accepted, with the documented exception for hosted CI and Linux validation | 2026-12-02 |
| Design amendment (targets, policies, approvals) | Accepted after independent review; M2 authorized without an extra checkpoint | 2026-12-02 |
| M2 | Conditionally accepted: AC-M2-01 accepted; AC-M2-03 accepted subject to independent recalculation and differential testing (done in M3); SAFE-authored controls to be reviewed under AC-M3-11; M1 hosted-CI/Linux exception preserved | 2026-12-02 |
| M3 | Conditionally accepted; AC-M3-11 open for the owner's content review; M4 authorized; M1 hosted-CI/Linux exception preserved; containment safeguards and risk records preserved; Git-history secrets and container/infrastructure coverage retained as explicit requirements | 2026-12-02 |
| M2 (final) | Accepted; AC-M2-03 closed (independent FIRST reference comparison) | 2026-12-02 |
| M4 | Conditionally accepted; exceptions AC-M3-11, AC-M4-01, AC-M4-08, D3/D5, AC-M1-10 retained; M5 authorized; AI classification refinement required (done in M5) | 2026-12-02 |
| M5 | Conditionally accepted; M6 authorized with the web-testing extensions; Playwright, one browser and OWASP ZAP authorized (3 GiB, pinned, integrity-verified, SAFE-managed); R-44 not accepted; exceptions AC-M1-10, AC-M3-11, AC-M4-01, AC-M4-08, D3/D5 and native macOS runtime validation retained; no macOS VM provisioning | 2026-12-02 |
| M7 | Accepted; M8 authorized (security assurance, release-readiness validation, self-assessment); R-48 conditionally accepted in a narrow scope; 3 GiB budget for container/IaC tools and data; no M9, no v1.0 publication | 2026-12-03 |
| M6 | Conditionally accepted: AC-M6-07 satisfied (current visual design acceptable for v1.0 development; aesthetic refinements deferred until after v1.0); subject to disclosure remediation and the outstanding AC-M6-01/05/06/08 functionality; R-48 not permanently accepted; all earlier exceptions retained; M7 authorized; GitHub publication of `audiophreak/safe` authorized after disclosure remediation and publication validation | 2026-12-03 |

## Owner decisions

| ID | Decision | Status |
|---|---|---|
| D1 | Naming as above; repository `audiophreak/safe`; keep workspace name during M1 | Decided 2026-12-01 (ADR-0001) |
| D2 | Apache-2.0; third-party licences reviewed separately | Decided 2026-12-01 (ADR-0010, docs/third-party-licensing.md) |
| D4 | Scanner installation | **Authorized 2026-12-02:** free, official, version-pinned scanners into a SAFE-managed directory; no sudo, global installs, Homebrew changes, paid services or model inference; 2 GiB budget (used about 0.8 GiB) |
| D3 | Models and billing | **Decided 2026-12-02 (M4 assignment):**<br>• configurable provider, model and effort per phase;<br>• preferences: Opus 5.5 High standard review; Fable 5.2 High deep review; Fable 5.2 High/Extra High complex reasoning and dynamic work; separately configurable challenge model;<br>• default additional metered authorization **USD 0**, with per-assessment and monthly budgets, request limits, estimates, bounded retries, a ledger and checkpoints;<br>• no live probes, paid inference or account changes during M4;<br>• no silent model or paid fallback (ADR-0023) |
| D5 | Provider integration | **M4 assignment:**<br>• provider-independent engine: fake, manual, optional unmodified local Claude Code, optional API;<br>• fake and manual operational;<br>• real inference disabled pending authorization;<br>• no approval claim and no credential handling (ADR-0022).<br>**Open at the M8 readiness gate:** documentation reviewed and a bounded plan prepared (docs/m8-ai-provider-review.md); decision package docs/m8-owner-decision-package.md. Live AI disabled, metered USD 0 |
| D7 | Runtime web-testing tools | **Authorized 2026-12-02 (M6 assignment):** Playwright, one suitable browser and OWASP ZAP; official, version-pinned, integrity-verified, SAFE-managed or project-local; container execution preferred; combined budget 3 GiB (used ≈ 2.95 GB); no global Docker settings, global packages, `sudo`, paid services or additional browsers; no macOS VM download |
| D8 | Visual design | **Decided 2026-12-03:** AC-M6-07 satisfied; current visual design acceptable for v1.0 development; aesthetic refinements deferred until after v1.0; functional, accessibility, security and usability improvements continue |
| D6 | Publication | **Authorized 2026-12-03 (M7 assignment):** create the public repository `audiophreak/safe` after the disclosure failure is resolved and publication validation passes. Push `main` and its reviewed history and later validated M7 commits. Hosted CI may use the December Actions allocation. No formal v1.0 release |
| — | Production testing scope | Owner requirement 2026-12-01: separately authorized, P1/P2 only in v1; production exploitation and destructive testing disabled (ADR-0018) |

## Process deviations

| Date | Deviation | Handling |
|---|---|---|
| 2026-12-01 (M0) | One `claude -p` probe with `claude-fable-5-2` was run during M0 discovery before metered usage had been authorized; it may have been billed as usage credits. SAFE cannot verify whether it was billed. | Recorded; D3 deferred; BILL-01…08 make paid usage fail closed; M1 used no model provider at all. |

## M1 progress ledger

| Date | Step | Result |
|---|---|---|
| 2026-12-01 | Workspace verification | Canonical repo at the workspace path; valid Git repo on `main`; clean tree; no remotes; commit `3c59fe7` present with 42 tracked files matching the M0 report; no missing artifacts; no relocation damage |
| 2026-12-01 | M0 disclosure check re-run (tree + history) | PASS (gitleaks clean) |
| 2026-12-01 | Naming availability check (read-only lookups) | PyPI `safe` taken (unrelated); `safe-assessment-framework` free; Homebrew core `safe` absent; GitHub `audiophreak/safe` 404 |
| 2026-12-01 | D1/D2/D3/D5 recorded; ASAF removed from active docs; BILL/INT requirements added | Done (ADR-0001, 0006, 0010, 0016) |
| 2026-12-01 | Package foundation: uv, exact pins, `exclude-newer` 2026-11-17, Typer CLI, Pydantic config | Done |
| 2026-12-01 | SQLite store, migrations, state machine, controller, runner, supervision, snapshots | Done |
| 2026-12-01 | Local API: gateway, launch tokens, sessions, CSRF, SSE replay; minimal monitor page | Done |
| 2026-12-01 | Resource safeguards, adapter contracts, simulated adapters, billing policy | Done |
| 2026-12-01 | Disclosure checker extended (runtime artifacts, tokens, e-mails, lockfiles, commit metadata, artifacts) | Done; PASS |
| 2026-12-01 | Local validation | ruff clean; `mypy --strict` clean (40 files); **227 passed, 0 failed, 0 skipped**; branch coverage **87 %** (subprocesses included); `safe self-test` PASS |
| 2026-12-01 | Documentation: M1 implementation, CLI reference, local API, configuration, limitations, development, naming/migration, licensing, ADR-0013…0016, traceability, threat model | Done |
| 2026-12-01 | Local Git commits (no push) | See `git log` |
| 2026-12-01 | Requirements amendment (owner instruction): assessment targets, testing capabilities, aggressiveness policies P1–P5, exploit-validation approvals, AI-directed testing enforcement, console additions | **Design only**: docs/targets-and-testing-policies.md, ADR-0017–0019, requirements TGT/CAP/POL/APR/AIDYN/UI-11…21/EVD-07…09, data model, threat model T26–T36, new risk register, future ACs (AC-M2-07/08 … AC-M8-06…08; existing ACs unchanged), roadmap allocation M2–M8. No engine code changed; M1 gate still pending |
| 2026-12-01 | Disclosure checker false positive: the host's name had become the generic "Mac", matching ordinary prose | Tool now ignores generic device names (regression test added); `public_release_check.py --history` PASS |

## M2 progress ledger

| Date | Step | Result |
|---|---|---|
| 2026-12-02 | Baseline reconciliation: 18 modified + 5 new files of the design amendment verified (ADR-0017…0019, eight target kinds, four axes, P1–P5, I0–I3, correlation, applicability, approvals, production limits, T26–T36, R-01…R-20, AC-M2-07/08 and future ACs present) | Committed locally (`18fc5af`) |
| 2026-12-02 | Disclosure checker: negative regressions proving the generic-hostname exception does not weaken detection of personal paths, private hostnames, private application identifiers (owner-private denylist outside the repo), credentials/tokens, account information, runtime artifacts and evidence | Added private-hostname, denylist and evidence-directory detection; 41 checker tests pass; committed (`b2b1da7`) |
| 2026-12-02 | Full M1 regression before M2 | ruff/mypy clean; **245 passed, 0 failed, 0 skipped**; coverage 87 %; first disclosure run FAILED on the new tests' own synthetic strings → fixed (strings split); disclosure `--history` PASS; self-test PASS; CLI honesty exit 5 |
| 2026-12-02 | Owner's additional requirements documented: APR-11…13, TGT-09/10, NET-01…05, ENV-01…05, ISO-01…03; ACs AC-M2-09, AC-M5-18…22, AC-M8-09/10; threats T37–T40; risks R-21…R-23; ADR amendments | Done |
| 2026-12-02 | Amendment schemas (`safe_framework.schemas`), v1 code ceilings, pure decision functions, JSON Schema export (`schemas/`) | Done; 23 positive fixtures, 69 negative cases (AC-M2-07/08/09) |
| 2026-12-02 | Standards engine: descriptors, verified import, parsers (ASVS CSV, CWE XML, CWE view, Markdown categories, CVSS tables), HTTPS fetch allowlist, migration v2 with immutable catalogs and pins, applicability, coverage, mappings, CVSS v4.0 algorithm aligned with the FIRST reference, CLI | Done; verified with synthetic catalogs |
| 2026-12-02 | Read-only checks of official sources (no downloads): ASVS CSV header, CWE view 1435, FIRST calculator files and licence, sizes by HEAD request | Recorded in standards-strategy §2.1 |
| 2026-12-02 | Disclosure check flagged `id@1.0` version pins in new tests as e-mail addresses | E-mail pattern now requires an alphabetic top-level label; regression test proves real addresses are still detected |
| 2026-12-02 | One run hit an intermittent ResourceWarning in the M1 test `test_service_end_to_end` (shutdown probe via module-level `httpx.get`) | Probe now uses an explicitly closed client; 5 repeated runs and the next full run passed |
| 2026-12-02 | Local validation (`~/Claude/safe-m2-validate.sh`) | ruff/format clean; `mypy --strict` clean (60 files); schemas drift-free; **419 passed, 0 failed, 3 skipped** (official-artifact tests: NOT validated); branch coverage 88 %; disclosure `--history` PASS; self-test PASS; CLI honesty exit 5 |
| 2026-12-02 | Official artifact retrieval (AC-M2-01/03) | Owner authorized the seven files plus additional official artifacts (< 25 MiB extra) |
| 2026-12-02 | Baseline re-verified: commits `18fc5af`, `b2b1da7`, `7d7a1f0`, `84a222c` present; tree clean; no remote | Verified |
| 2026-12-02 | Fetch script review | The curl script followed redirects without host checks and had no timeouts; replaced by `~/Claude/safe-m2-fetch-official.py` (per-source host allowlist re-checked per redirect, HTTPS only, timeouts, size caps, atomic no-overwrite install, 0600/0700, no execution, Git blob id cross-check, private manifest) |
| 2026-12-02 | Acquisition (45 files, 5.45 MiB) into the private artifacts directory | All installed; Git blob ids matched GitHub's listings at the pinned commits; no publisher checksums or signatures exist |
| 2026-12-02 | Finding: ASVS `v5.0.0` is a mutable branch (commits on the retrieval day), not the release tag | Descriptor rebound to tag `v5.0.0_release`, commit `5cf9b03`; the test forbids `main`/`master`/`latest` URLs |
| 2026-12-02 | ASVS 5.0.0 cross-check | CSV = nested JSON = flat JSON: 345 requirements, 17 chapters, 80 sections, L1 70 / L2 183 / L3 92; release asset differs only in CRLF line endings |
| 2026-12-02 | CWE 5.0 | 984 weaknesses, 431 groupings (renamed from categories in schema cwe-8), 62 views, 67 deprecated; parser rewritten (kinds, usage, deprecation references) |
| 2026-12-02 | FIRST CVSS v4.0 | Tables and `cvss_score.js` pinned at `c5b0d409`; SAFE algorithm reviewed line by line (no difference found); 63/64 published example scores match; the 64th (log4shell "Base" 8.2) proven to be a page error from FIRST's lookup table (9.2) |
| 2026-12-02 | Category catalogs | Top 10 2025 and API Top 10 2023 pinned at commits (no tags exist); WSTG 4.2 checklist (tag) has a duplicated official id `WSTG-INPV-13` (kept as ambiguous); MASVS 2.1.0 release YAML (24 controls) |
| 2026-12-02 | Requirements reconciliation (owner list of 31 capabilities) | docs/m2-requirements-reconciliation.md; omissions implemented: CWE groupings/deprecation/usage and classification check, WSTG/MASVS parsers, SAFE-authored macOS and shell/launchd baselines, applicability uncertainty, explicit denominators, versioned ids, cross-assessment containment, JSON/CSV exports with formula-injection protection, applicability profiles bound at creation (migration v3), crash-safe install with quarantine and `verify`, read-only API views, new CLI commands; AC-M2-10, AC-M3-10/11 added |
| 2026-12-02 | Official CWE test caught a SAFE-authored reference to CWE-377 (deprecated in CWE 5.0) | Replaced with CWE-378/379/459; descriptor hashes re-pinned |
| 2026-12-02 | First full run after reconciliation: an M1 store test asserted schema version 2 | Updated to 3 (migration v3 is intentional); no behaviour change |
| 2026-12-02 | Local validation after reconciliation (`~/Claude/safe-m2-validate.sh`, official artifacts provided) | ruff/format clean; `mypy --strict` clean (65 files); schemas drift-free; **465 passed, 0 failed, 0 skipped**; official-artifact tests 13 passed, 0 skipped; branch coverage 88 %; disclosure `--history` PASS; self-test PASS; CLI honesty exit 5. End-to-end CLI check with the official files in a throwaway SAFE home: imports, `cvss`, `cwe`, `verify` OK |
| 2026-12-02 | M2 | **At the acceptance gate.** Owner decisions needed: AC-M2-03 (63/64 examples plus one proven page error) and review of the SAFE-authored baselines (recorded as AC-M3-11) |
| 2026-12-02 | M2 conditional acceptance and M3 authorization received; END OF ASSIGNMENT marker confirmed (the first copy was truncated in section 6, so implementation waited for the complete message) | Recorded |
| 2026-12-02 | Baseline reproduced before M3: commits c8cbf12 and 6599410; 465 passed, 0 failed, 0 skipped; branch coverage 88 %; disclosure PASS; self-test PASS | Verified |
| 2026-12-02 | AC-M2-03 exception: FIRST cvss_score.js (reviewed revision) executed in isolation (JavaScriptCore inside a deny-by-default Seatbelt profile; reads only the reviewed files; no writes; no other exec) | Disputed vector scores 9.2 in the reference = SAFE; the page's 8.2 is the E:P value. Differential: 0 mismatches over 524,880 exhaustive Base×Threat vectors, about 60,000 random Environmental/Supplemental vectors, defaults, rounding near-ties and severity boundaries; 15 invalid vectors refused (docs/cvss-differential-validation.md) |
| 2026-12-02 | AC-M3-11 review of the 47 SAFE-authored controls | Baselines 1.1.0: SIGN-6 merged into IPC-1 (duplicate); LA-8 reworded (unsupported convention); four verification methods corrected; applies_when/procedure/evidence/check added to every control (docs/safe-baselines-review.md). Owner content review still pending |
| 2026-12-02 | D4 scanner acquisition: 6 tools plus rules, schemas and OSV databases installed by `safe tools install --all` from official pinned sources | All hashes verified; all arm64; about 800 MiB of the 2 GiB budget (docs/scanner-inventory.md) |
| 2026-12-02 | Containment (ADR-0020) built and tested before any real scanner ran on fixtures | Seatbelt profile per job; denied: snapshot write, outside read, TCP, DNS, shell and target exec; CPU, file-size and wall limits; escaped-daemon sweep by job token |
| 2026-12-02 | Findings while integrating real tools | Gitleaks always loads the target's .gitleaksignore (now excluded through a hard-linked view); OSV 2.x expects osv-scalibr/ database paths and walks from /; semgrep-core runs uname and loads CA certificates (narrow allowances); Python ignores SIGXFSZ (limit detection hardened); the M1 static test caught an os.killpg outside identity.py (fixed) |
| 2026-12-02 | M3 implementation: adapters (Gitleaks, OSV-Scanner offline, Syft CycloneDX 1.7, Semgrep CE, Bandit, ShellCheck, SAFE native checks), findings and deduplication, CWE/CVE validation, CVSS from publisher vectors, SARIF/CycloneDX schema validation, static mode, git_revision/artifact/container_image targets, `safe plan`, `safe tools`, `safe findings`, `safe scans`, read-only API views, migration v4 | Done (docs/m3-implementation.md) |
| 2026-12-02 | Fixture ground truth | Quick depth 33/33 planted conditions; hardened twin reports none of them; 6 measured false positives pinned; app artifacts 5/5; image SBOM verified |
| 2026-12-02 | M3 consolidated validation (`~/Claude/safe-m3-validate.sh`) | ruff/format/`mypy --strict` clean (79 files); schemas drift-free; tools verified; **570 passed, 0 failed, 0 skipped**; branch coverage 83 %; wheel contents complete; disclosure `--history` PASS; self-test PASS; honesty checks exit 5; no leftover processes |
| 2026-12-02 | M3 | **At the acceptance gate.** Owner decisions: M3 acceptance, AC-M3-11 content review of the SAFE baselines, D3/D5 before M4 |
| 2026-12-02 | Intermittent unclosed-connection warning (M1 service test) | Root cause: socket left for garbage collection when module-level httpx.get raised during the shutdown race (fixed earlier by closing the client deterministically). 20/20 repeated runs clean; not suppressed (unraisable warnings fail the suite) |

## M4 progress ledger

| Date | Step | Result |
|---|---|---|
| 2026-12-02 | M3 conditional acceptance and M4 authorization received (END OF ASSIGNMENT confirmed) | Recorded: M2 accepted and AC-M2-03 closed; M3 conditionally accepted (AC-M3-11 open for owner review); M4 authorized; M5 not authorized |
| 2026-12-02 | Baseline verification of de292d0 and 90237dc | Reproduced **570 passed, 0 failed, 0 skipped**; coverage 83 %; disclosure PASS; self-test PASS |
| 2026-12-02 | **Disclosure: the M3 implementation commit failed the lint gate** | `de292d0` was committed after the self-test note had been edited following the final validation run, so the M3 validation did not cover that edit and ruff (E501) fails at that commit. Fixed in `608d396` (note wrapped). `90237dc`'s ledger entry describes the validation run, not the committed tree. Lesson applied: the M4 commit is made only after the final validation run, with no edits in between |
| 2026-12-02 | Coverage-drop analysis (88 % → 83 %) | Instrumentation limit: `scanners/native_checks.py` runs only sandboxed. Real gaps: `scanners/toolchain.py` install paths (38 %) and `scanners/interop.py` error paths. 9 offline toolchain tests added (`tests/test_m3_toolchain.py`). They found a defect: same-second OSV snapshot collision silently reported "already installed" (fixed). Per-group coverage tool: `tools/coverage_groups.py` |
| 2026-12-02 | Anthropic documentation reviewed (Agent SDK overview, legal and compliance, data usage, CLI reference, model catalogue) | Key constraints: no third-party claude.ai login or credential intermediation; end users may use the unmodified binary with their own login; API keys for products; retention terms; Fable 5.2 requires 30-day retention; `--fallback-model` and server-side fallbacks exist and are **not** used |
| 2026-12-02 | AI engine: sessions, providers (fake, manual, claude_code, anthropic_api), routes, catalog, billing and ledger, disclosure policies, context builder, prompts, schemas, findings, CLI `safe ai`, read-only API, migration v5 | Done (docs/m4-implementation.md, ADR-0022, ADR-0023) |
| 2026-12-02 | Default `ai.enabled_providers` changed from `[fake]` to `[fake, manual]` | The manual workflow must be operational in M4, and it initiates no inference. Two M1 config tests and the example config updated accordingly |
| 2026-12-02 | M4 tests (`tests/test_m4_ai.py`, 55 tests) | All Section-7 items covered with synthetic fixtures, the fake provider, the manual workflow, a local `claude` stub and an SDK-shaped fake client. No live provider |
| 2026-12-02 | Defects found while testing M4 | Provider pipes left open (ResourceWarning) → closed explicitly. Executor liveness check refused the caller's own process (identity protection) → dedicated check. Claimed CWEs ignored in fingerprints when no catalog was pinned → claimed CWEs used. Invalid-evidence records could absorb valid findings → separate fingerprints |
| 2026-12-02 | First full regression after the M4 changes | 597 passed, 2 failed (schema-drift tests: the run started before the new AI schemas were exported; re-run after export: passed), 35 skipped (that ad-hoc run did not set the official-artifact variable; the validation script does) |
| 2026-12-02 | Documentation | ADR-0022/0023; AI billing and disclosure policies; M5 isolation architecture; AC-M3-11 copy-ready review; requirements AI-09…12, BILL-09, TOOL-04/05; traceability; ACs (M4 status, AC-M4-11…15); risks R-36…R-42; CLI/API/configuration; known limitations; README |
| 2026-12-02 | First consolidated validation (`~/Claude/safe-m4-validate.sh`) | 634 passed, 0 failed, 0 skipped; disclosure PASS; self-test PASS. **The script's own check failed:** `safe ai providers --json` printed `metered_authorization_usd` as `[REDACTED]`, because output redaction removes values of keys containing "authorization". Fixed with an explicit allowlist of two SAFE non-secret keys (`metered_authorization_usd`, `api_key_env`); their values still pass pattern redaction. Regression test added. The same run predates two robustness changes: unexpected executor exceptions now end the session as INTERRUPTED immediately, and provider process identity is recorded as soon as the process starts |
| 2026-12-02 | **Final consolidated validation** (`~/Claude/safe-m4-validate.sh`, final tree) | ruff/format/`mypy --strict` clean (90 files); schemas drift-free; tools verified; **635 passed, 0 failed, 0 skipped**; coverage 85.2 % overall (87.0 % excluding the sandboxed-subprocess module); groups: engine 86.5 %, authorization 89.4 %, storage 90.9 %, scanner 88.0 %, AI 91.1 %; wheel complete; disclosure `--history` PASS; self-test PASS; honesty checks exit 5; default AI config verified; no leftover processes. Only documentation changed afterwards (lint, typing and disclosure re-run before the commit) |
| 2026-12-02 | M4 | **At the acceptance gate.** Owner decisions: M4 acceptance; D5/D3 for any live provider (enable `claude_code` or `anthropic_api`, record inference and metered authorizations, approve adding a pinned `anthropic` SDK); AC-M4-01 (second half) and AC-M4-08 need authorized live runs; AC-M3-11 content review still open |


## M5 progress ledger

| Date | Step | Result |
|---|---|---|
| 2026-12-02 | M4 conditional acceptance and M5 authorization received (END OF ASSIGNMENT confirmed before implementation) | Recorded; M6 not authorized |
| 2026-12-02 | Baseline reconciliation | The earlier monitor result (634 passed, `exit=1`, `m4-validation.log`) was the *first* M4 run, on an uncommitted tree before the redaction fix; the script's own default-provider check failed there. The final M4 run (635 passed, `exit=0`, `m4-validation-final.log`) used the final code; only documentation changed before commit `eebc086`/`e2714d8`. Re-run on the exact committed tree (HEAD `e2714d8`, tree `b9f65f6`, clean): **635 passed, 0 failed, 0 skipped, exit 0** (`m5-pre-baseline.log`) |
| 2026-12-02 | Runtime inventory (read-only) | Docker Desktop 29.10.1 (linux/arm64, seccomp, cgroup v2) installed, shared with other projects; official `nginxinc/nginx-unprivileged:1.30.6-alpine` (njs) present by digest; ZAP, Java, Playwright, browser bundles, VM tools and macOS images absent; 276 GiB free; nothing installed or downloaded |
| 2026-12-02 | Isolation prototype with throwaway SAFE-labelled resources | Offline build; internal network blocks direct-IP and DNS egress and `host.docker.internal`; non-root, no capabilities, read-only root, cgroup limits; loopback-only gateway; prototype removed and verified |
| 2026-12-02 | AI classification refinement (owner instruction) | Upheld challenge → `model_corroborated` (never `source_supported`); evidence basis split into model / source / runtime (migration v6) |
| 2026-12-02 | M5 implementation | Runtime layer (container_i2, environments, replicas, comparison), typed operations, policy engine, persistent approvals, adaptive workflow with synthetic provider, correlation, macOS preflight/VM feasibility, keep-awake, CLI `safe runtime/dynamic/approvals`, API routes, schemas (docs/m5-implementation.md, ADR-0024/0025) |
| 2026-12-02 | Defects found while building and testing | Docker Desktop rejects `max-file=1` with compressed logs (→ 2); private snapshot file modes made images unreadable for the unprivileged user (→ SAFE-owned context copy with normalised modes); gateway config written 0600 (→ 0644 inside the private build dir); nginx resolver timeout 30 s slowed blocked-egress checks (→ 2 s); reproductions of approved validations created stray requests (→ reuse the original approval); per-action rate limiter let production checks exceed 1 req/s (→ one limiter per session run); server-side risk table wrongly applied to macOS environments; regex look-ahead unsupported by pydantic (→ traversal validator) |
| 2026-12-02 | Measured runtime requirements | Per replica: provision 2.0–2.4 s, teardown 1.6 s, ~10 MiB real memory (limits 256 MiB), ~35 KB extra image layers per service, 3 containers / 2 networks |
| 2026-12-02 | First consolidated M5 validation | Stopped at the format gate (a test added after formatting); fixed |
| 2026-12-02 | Second consolidated M5 validation | ruff/format/`mypy --strict` clean (107 files); schemas drift-free; **666 passed, 0 failed, 0 skipped**; coverage 85.6 % (87.1 % excluding the sandboxed-subprocess module); wheel complete (134 files). **Disclosure check FAILED**: a new risk-register row named a private operational project. Name removed; full-history disclosure PASS. The script stopped there, so self-test and leftover checks are re-run on the committed tree (next row) |
| 2026-12-02 | **Final consolidated validation on the exact committed tree** (HEAD `aaa2743`, tree `cd32015`, clean; `~/Claude/safe-m5-validate.sh`) | ruff/format/`mypy --strict` clean (107 files); schemas drift-free; Docker 29.10.1 and pinned base image present (no pulls); **666 passed, 0 failed, 0 skipped**; coverage 85.6 % (87.2 % excluding the sandboxed-subprocess module); groups: engine 86.7 %, authorization 89.8 %, storage 90.9 %, scanner 88.1 %, AI 91.1 %; wheel complete (134 files); disclosure `--history` PASS; self-test PASS; honesty checks exit 5; default AI configuration verified; zero SAFE-labelled containers, networks, images and volumes; no leftover processes; **exit 0** |
| 2026-12-02 | M5 | **At the acceptance gate.** Owner decisions: M5 acceptance; install ZAP/Playwright (sizes in m5-implementation §2); provision an I3 macOS VM; accept the gateway egress residual (R-44); open exceptions AC-M3-11, AC-M4-01, AC-M4-08, D3/D5, AC-M1-10 |


## M6 progress ledger

| Date | Step | Result |
|---|---|---|
| 2026-12-02 | M5 conditional acceptance and M6 authorization received (END OF ASSIGNMENT confirmed) | Recorded; M7 not authorized |
| 2026-12-02 | Baseline on the exact committed tree (HEAD `1fa90ef`, tree `b9410b2`, clean) | **666 passed, 0 failed, 0 skipped**; disclosure PASS; self-test PASS; zero SAFE-labelled Docker objects; exit 0 (`m6-pre-baseline.log`) |
| 2026-12-02 | Storage and Docker capacity verified before installing | Host 242 GiB free; Docker VM disk 118.6 GB free; containerd snapshotter |
| 2026-12-02 | Installations (authorized) | Playwright 1.65.2 (dev group + extra `browser`); host Chrome-for-Testing headless shell 159.0.8154.6 for console validation (receipt; no publisher checksum exists); `safe-tool/safe-browser` (Alpine chromium-headless-shell 158.0.8127.36-r0) and `safe-tool/safe-zap` (ZAP 2.17.0, publisher SHA-256 verified, OpenJDK 21 JRE); cryptography 50.0.2; 637 console build packages (registry signatures verified, install scripts disabled). Total ≈ 2.95 GB of 3 GiB |
| 2026-12-02 | R-44 investigation | Disabling masquerade on the edge bridge does not stop IP egress on Docker Desktop: probe connections to a public address and to the LAN gateway succeeded. Gateway and edge network removed; `docker exec` relay designed, prototyped (47 ms per connection, relay egress blocked) and integrated (ADR-0027) |
| 2026-12-02 | HTTPS replicas | Per-environment disposable CA, SNI, leaf pinning, certificate change stops the action. The first run caught Python's strict X.509 rule (key identifiers added; strict mode kept) |
| 2026-12-02 | Browser and ZAP adapters | Hardened per-action containers on the internal network, statically verified and egress-checked; CDP over the relay; SAFE-built ZAP plans; active scan denied under P2. Chrome forced HTTPS for the single-label host `app` (HSTS-preloaded TLD): fixture alias renamed, HTTPS upgrade features disabled, limitation recorded |
| 2026-12-02 | M5 regression on the relay design | 31/31 dynamic tests passed |
| 2026-12-02 | Console | Next.js static export (11 pages) served by FastAPI with per-page script-hash CSP; console read models and actions; detached dynamic executor; `safe console` / `safe console stop`; `tools/build_console.py` |
| 2026-12-02 | Defects found by M6 tests | `simulated: true` for static assessments (honesty defect since M1); `SAFE_TOOLS_DIR` not passed to service-spawned runners; WAL side-file race (`connect()` 500 under concurrent polling); production accepted a P3+ *selection*; Next HEAD prefetch requests; null target identity crashed the wizard; the M1 launch page referenced a removed stylesheet. All fixed with regression tests |
| 2026-12-02 | Disclosure check before commit | **FAIL**: the `/assessments` route directory matched the evidence-directory guard, and gitleaks flagged Next's generated preview keys in the ignored `console/.next` build cache. Route renamed to `/assessment-list` (guard unchanged); the build script now removes its own caches. Re-run PASS |
| 2026-12-02 | First consolidated M6 validation (HEAD `489ae82`) | Gates through the deterministic-build check passed; test suite **717 passed, 1 failed**: an M5 CLI test still expected the removed `browser.dom_check` placeholder. It also exposed that `safe runtime check` listed browser/ZAP operations as available regardless of the tool images. `runtime check` now reports them unavailable unless the verified images (and Playwright) are present; test updated. Script stopped at the failure; re-run on the fixed tree |
| 2026-12-02 | Second consolidated M6 validation (HEAD `ed9cfcf`, tree `41c2626`, clean) | **718 passed, 0 failed, 0 skipped**; all gates PASS; exit 0. Its console start/stop step revealed that `safe console --print-url --json` printed a *redacted* sign-in token, so the link was unusable (human mode was correct). Fixed to match `safe open --print-url`, with a test that the token works exactly once |
| 2026-12-02 | UI evidence | 30 screenshots (desktop, mobile, dark mode, approvals, findings with evidence, dynamic HTTPS session, cleanup) in `~/SecurityAssessments/planning/m6-ui/` |
| 2026-12-02 | **Final consolidated validation on the exact committed tree** (HEAD `a28f50c`, tree `cfca6c7`, clean; `~/Claude/safe-m6-validate.sh`, log `m6-validation-final.log`) | ruff/format/`mypy --strict` clean (128 files); schemas drift-free; console lint/typecheck/Vitest 8/8/format clean; 637 npm registry signatures verified; packaged export equals a fresh build; browser and ZAP images verified against receipts; Playwright present; **719 passed, 0 failed, 0 skipped** (Docker, real scanners, official artifacts, HTTPS, browser, ZAP and console E2E included); coverage 85 %. Groups: engine 86.6 %, authorization 89.9 %, storage 90.9 %, scanner 88.1 %, AI 91.1 %, runtime/dynamic 86.9 %, console/API 87.7 %. Wheel 217 files incl. the console export (no source maps); artifact and full-history disclosure PASS; self-test PASS; honesty checks exit 5; default AI configuration verified (metered USD 0); `safe console` start/stop verified; zero SAFE-labelled containers, networks, images and volumes (2 `safe.tool` images kept by design); no leftover processes; **exit 0** |
| 2026-12-02 | M6 | **At the acceptance gate** (see the consolidated validation row and the final report) |

## M7 progress ledger

| Date | Step | Result |
|---|---|---|
| 2026-12-03 | M6 conditional acceptance, M7 and publication authorization received (END OF ASSIGNMENT confirmed) | Recorded; M8 not authorized |
| 2026-12-03 | Owner-reported M6 validation failure (`gitleaks dir: leaks found`, HEAD `4ba9aad`) reproduced without re-running the suite | Root cause: gitleaks scanned the whole working directory, including git-ignored `tests/__pycache__`. The `.pyc` held a **synthetic** GitHub-token fixture that CPython had constant-folded from split literals. Claude Code's shell sets `PYTHONDONTWRITEBYTECODE=1`, so earlier Claude runs never wrote the file. History clean; no real credential. Analysis: `docs/disclosure-failure-2026-12-03.md` |
| 2026-12-03 | Disclosure remediation | 21 fixtures now built at run time (`assemble`). New compiled-constant check. Gitleaks runs over tree, workspace, history and artifacts with redacted fingerprints. No exclusions; workspace scope stays blocking. Regression tests added |
| 2026-12-03 | Full validation of the remediation commit (HEAD `ba61c8a`, tree `104231c`, clean; `safe-m6-validate.sh` v2 under the new runlog standard, bytecode writing enabled) | **734 passed, 0 failed, 0 skipped**; coverage 85.4 %; disclosure PASS on tree, compiled constants, workspace, history and artifacts; console start/stop; no leftovers; exit 0. Results: `validation-logs/safe-m6-validate-20261203T192333Z-f1e177/` |
| 2026-12-03 | Publication | Pre-publication review passed (one ref; no sensitive file types in history; noreply identities; licensing; workflow pins verified against upstream tags v7.0.1/v7.1.0/v7.0.2). README states under-development status (`bf529ba`). Created public `audiophreak/safe`; pushed `main` (remote commit and tree equal local: `bf529ba`, tree `027f531`). Least-privilege Actions, secret scanning, push protection, Dependabot alerts and private vulnerability reporting enabled |
| 2026-12-03 | Hosted CI run 47188387440 on `bf529ba` | **Failed.** Results: quality (Linux mypy: Darwin-only branch unreachable); Ubuntu 3.13/3.14 (sandbox-dependent tests errored instead of skipping; self-test /tmp ownership); macOS 3.13/3.14 (663–664 passed, 69 skipped; `dynamic start` required Docker for staging (product defect); one timing flake on 3.13). Fixed in M7 |
| 2026-12-03 | M7 implementation | Reporting (5 formats, schema validation, profiles, exports, `safe verify`); release gate and policy; risk acceptance; dispositions; remediation; audit chain; console Reports and Risk pages; multi-target, disciplines, settings, P5 scope; stall/crash and control-matrix E2E; R-48 relay hardening; Git-history secret scanning (race between gitleaks' hard-link view and concurrent snapshot verification found and fixed); CI portability fixes |
| 2026-12-03 | **Full M7 validation on the exact committed tree** (HEAD `014f643`, tree `eef79f8`, clean; `~/Claude/safe-m7-validate.sh` v1; results `validation-logs/safe-m7-validate-20261203T201243Z-795c70/`) | ruff/format/`mypy --strict` clean on macOS and `--platform linux` (141 files); schemas drift-free; console lint/typecheck/Vitest 8/8/format clean; 637 signatures verified; export equals a fresh build; **820 passed, 0 failed, 0 skipped** (Docker, real scanners, official artifacts, HTTPS, browser, ZAP active scan, console E2E incl. M7); coverage 85.6 % (engine 88.2, authorization 89.9, storage 90.9, scanner 88.0, AI 91.1, runtime/dynamic 87.0, console/API 88.4, reporting/governance 88.3); wheel 240 files; disclosure PASS (tree, compiled constants, workspace, history, artifacts); self-test PASS; AI defaults verified (metered USD 0); console start/stop; zero SAFE-labelled Docker objects; exit 0 |
| 2026-12-03 | Push `014f643`; hosted CI run 47197086500 | **Failed (recorded separately from macOS validation).** macOS 3.13/3.14: 743 passed, 76 skipped, 1 failed (`test_escaped_descendant_is_tracked_and_terminated`, intermittent on hosted runners only); Ubuntu 3.13/3.14: 673–674 passed, 145 skipped, 1–2 failed (same test on 3.13; one more sandbox-dependent console test lacked its skip); quality: disclosure check FAIL, 1201 `local-identifier:username` findings because the CI account name "runner" is a common word in SAFE's code. Fixes: generic CI account names excluded from the username identifier (regression test), skip added, failure diagnostics added to the intermittent test |
| 2026-12-03 | Push `b935ead`; hosted CI run 47199124233 | quality **PASS** (lint, format, mypy, disclosure with history and gitleaks on Linux). Tests: macOS 3.13/3.14 744 passed, 76 skipped, 1 failed; Ubuntu 3.13/3.14 674 passed, 146 skipped, 1 failed. The single failure was `test_escaped_descendant_is_tracked_and_terminated`. Its new diagnostics showed a **real supervision defect**: a descendant first seen inside the worker's group that later calls `setsid` was never re-checked (no warning, stale process group recorded). Fixed: known descendants are re-checked and re-recorded on a group change (start time must match). Deterministic regression fault `escape_descendant_late` added; it fails without the fix and passes with it |
| 2026-12-03 | **Full M7 validation on the fix commit** (HEAD `9a0227d`, tree `0916479`, clean; results `validation-logs/safe-m7-validate-20261203T205749Z-fdd891/`) | **822 passed, 0 failed, 0 skipped**; coverage 85.6 %; all gates PASS (lint, format, `mypy --strict` macOS + Linux, schemas, console, deterministic export, wheel 240 files, disclosure on tree/compiled constants/workspace/history/artifacts, self-test, AI defaults, console start/stop, no leftovers); exit 0 |
| 2026-12-03 | Push `9a0227d`; hosted CI run 47205096128 | quality **PASS**; Ubuntu 3.13 **PASS** (676 passed, 146 skipped); Ubuntu 3.14 **PASS** (676/146); macOS 3.14 **PASS** (746 passed, 76 skipped); macOS 3.13 failed once in `test_self_test_smoke` (cause not visible: truncated assertion, now reports the failing checks) and on re-run in `test_manifest_expiry_requires_reauthorization` (4 s manifest window shorter than a slow runner's run, so expiry correctly FAILED the run; window widened, stop-before-expiry asserted). Skips are environment-dependent (no Docker, scanners, browser, official artifacts; Linux has no Seatbelt) and are not counted as passes |
| 2026-12-03 | Push `1a4e388`; **hosted CI run 47208688001: SUCCESS** | quality PASS (lint, format, mypy, full-history disclosure with gitleaks on Linux); macOS 3.13 and 3.14: 746 passed, 76 skipped; Ubuntu 3.13 and 3.14: 676 passed, 146 skipped; 0 failed. Skips are environment-dependent (no Docker, scanners, browser or official artifacts on hosted runners; no Seatbelt sandbox on Linux) and are not passes. Linux results are recorded separately; Linux is not a supported platform |
| 2026-12-03 | M7 | **At the acceptance gate** (final report) |
| 2026-12-03 | Script-output standard | `tools/runlog.py` + `tools/runlog.sh`: private full log, redacted upload-safe report and JSON summary under `~/SecurityAssessments/planning/validation-logs/`. Exit status, interruption, redaction and permissions tested (`tests/test_runlog.py`, 11 tests). `~/Claude/safe-m1…m6` scripts retrofitted; `safe-m6-validate.sh` v2 |

## M8 progress ledger

| Date | Step | Result |
|---|---|---|
| 2026-12-03 | M8 assignment received (first paste truncated; work started only after the complete text with END OF ASSIGNMENT) | M7 accepted; M8 authorized; M9 and v1.0 publication not authorized |
| 2026-12-03 | Baseline reproduced on `cadd6d9` (tree `80895f3`, clean) | 822 passed, 0 failed, 0 skipped; results `validation-logs/safe-m7-validate-20261203T225226Z-216c45/` |
| 2026-12-03 | R-48 | Narrow conditional acceptance recorded (`docs/risk-acceptances/R-48.json`, ADR-0035); excluded conditions tested independently (`tests/test_m8_r48.py`); R-44 mitigation retained |
| 2026-12-03 | AC-M3-11 | Baselines 1.2.0 implement every review change (change matrix); SIGN-1 and NET-1 downgraded to partial; PROC-4, PROC-5 and SH-10 added; SIGN-3 (Mach-O filetype) and LA-2 (`-c` anywhere, `Program`) checks corrected; 1.1.0 archived and reproducible (ADR-0034) |
| 2026-12-03 | TOOL-05 | `osv-os` (OS packages in root filesystems and OCI layouts, offline distribution databases) and `semgrep-iac` (Dockerfile/Compose/Kubernetes/Terraform; SAFE Compose rules); Grype evaluated and removed (3.5 GiB). Storage 1.9 GB of 3 GiB (ADR-0033). Found and fixed: excluded phases recorded an availability value the database refused (runner crash) |
| 2026-12-03 | Detection evaluation (held-out set v1) | Deterministic recall 22/22; all items 22/23 (IDOR logic flaw missed, expected); precision 0.859; reproducible; hardened fixture 0 confirmed High/Critical, 2 suspected (real advisories for pinned versions). Real-model metrics not measured |
| 2026-12-03 | Campaigns | Failure/recovery: 131 scenarios, 0 inconsistent states. Authorization: 8,960 decisions, 0 above the effective ceiling. Gate properties: 2,000 combinations; CONDITIONAL GO never conceals a mandatory verification gap; NO-GO precedence holds |
| 2026-12-03 | Containment | Enforcement probe: scanners run only if the kernel denies out-of-profile writes, reads and network; a non-enforcing `sandbox-exec` stand-in disables static assessments (fail closed). Alternatives evaluated (docs/sandbox-alternatives.md) |
| 2026-12-03 | Self-assessment (first run on `cadd6d9`) | Confirmed defect: Semgrep rule ids carried the local tools path (home directory and username) into findings and reports → fixed (`normalize_rule_id`, regression tests). Dynamic SQL column names hardened (`store.db.columns`). Details: docs/m8-self-assessment.md (public summary; findings stay private) |
| 2026-12-03 | Console | UI-02 implemented (architecture preview from file names, profile and baseline selection pinned at creation). WCAG 2.2 AA audit: 6 defect classes found and fixed; 48/48 page states 0 axe violations; keyboard/focus/reflow checks pass |
| 2026-12-03 | Release dry run | `tools/release_dryrun.py`: reproducible double build, contents, artifact disclosure, SHA256SUMS, clean install + self-test, secure defaults, upgrade from `bf529ba` with migration backup, rollback (old build refuses the newer database; restoring the backup works), Syft SBOM, local provenance. Third-party notices generated (`THIRD_PARTY_NOTICES.md`). CI job `release-dry-run` publishes nothing |
| 2026-12-03 | D3/D5 | Provider documentation reviewed (docs/m8-ai-provider-review.md); live-validation plan with caps; consolidated owner decision package (AI + VM). No inference, probe or paid request made |

## Verified facts (2026-12-01)

- Development host: macOS 27 on Apple silicon; Python 3.14.10; SQLite 3.54.1; uv 0.13.10; git present;
  gitleaks 8.30.1 and shellcheck installed (not used by SAFE yet).
- Claude Code CLI 2.1.326 flags verified at M0 (see docs/ai-assessment-architecture.md §3.1); M1
  did not execute the CLI.
- Standards baseline (M0): ASVS 5.0.0, OWASP Top 10:2025, API Top 10 2023, WSTG 4.2, CWE Top 25 2025,
  CVSS 4.0, SSDF 1.1, SLSA 1.2, CycloneDX 1.7, SARIF 2.1.0, MASVS 2.1.0.

## Assumptions

- Single user, single Mac, loopback-only service; same-user malware is outside the defended boundary.
- The owner installs scanners (or approves an installation step) at M3.
- Real-world targets are assessed only from M10/M12 onward, from isolated snapshots.

## Resumption instructions

1. Read this file, then `docs/m8-implementation.md`, `docs/m8-owner-decision-package.md`, `docs/m7-implementation.md`, `docs/m6-implementation.md`, `docs/m5-implementation.md`, `docs/m4-implementation.md`, `docs/m3-implementation.md`, `docs/m2-implementation.md`, `docs/known-limitations.md`,
   `docs/milestone-roadmap.md` and `docs/acceptance-criteria.md`.
2. Do not start a milestone whose gate is not recorded as owner-approved in "Gate approvals".
3. Validate locally before changing anything: commands in `docs/development.md`.
4. Record every step in the ledger with its date and result.
