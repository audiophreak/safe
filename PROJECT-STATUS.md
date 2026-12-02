# SAFE — Project status and progress ledger

SAFE (Security Assessment Framework for Everyone) is an open-source, locally hosted application
security assessment platform. This file is the durable, public-safe ledger that lets any session
resume after context compaction or interruption. Owner-private facts (host specifics, account
details, private targets) are kept outside this repository in `~/SecurityAssessments/planning/`.

## Current state

| Item | Value |
|---|---|
| Current milestone | **M3 — Deterministic scanner integration** |
| M1 state | **Accepted** 2026-12-02 (exception: hosted CI / Linux validation still pending) |
| M2 state | **Conditionally accepted** 2026-12-02 (AC-M2-01 accepted; AC-M2-03 exception resolved in M3: docs/cvss-differential-validation.md) |
| M3 state | Implemented and locally validated on synthetic fixtures; **at the M3 acceptance gate** (owner review; AC-M3-11 owner content review pending) |
| Next milestone | M4 (not started; requires owner approval at the M3 gate and decisions D3/D5) |
| Version | `0.1.0.dev1` (unreleased) |
| Naming (D1) | SAFE · `safe` · SAFE Console · distribution `safe-assessment-framework` · import `safe_framework` |
| Licence (D2) | Apache-2.0 |
| Local workspace | `~/Developer/application-security-framework` (migration to `~/Developer/safe` planned, not done) |
| Remote repository | Not created. Intended: `audiophreak/safe` (public). No push, tag or publication authorized |
| Hosted CI | Workflow defined (`.github/workflows/ci.yml`); **never run** |

## Gate approvals

| Milestone | Owner decision | Date |
|---|---|---|
| M0 | Conditionally accepted (independent architecture review); reconciliation and M1 authorized | 2026-12-01 |
| M1 | Accepted, with the documented exception for hosted CI and Linux validation | 2026-12-02 |
| Design amendment (targets, policies, approvals) | Accepted after independent review; M2 authorized without an extra checkpoint | 2026-12-02 |
| M2 | Conditionally accepted: AC-M2-01 accepted; AC-M2-03 accepted subject to independent recalculation and differential testing (done in M3); SAFE-authored controls to be reviewed under AC-M3-11; M1 hosted-CI/Linux exception preserved | 2026-12-02 |
| M3 | Pending (acceptance gate) | — |

## Owner decisions

| ID | Decision | Status |
|---|---|---|
| D1 | Naming as above; repository `audiophreak/safe`; keep workspace name during M1 | Decided 2026-12-01 (ADR-0001) |
| D2 | Apache-2.0; third-party licences reviewed separately | Decided 2026-12-01 (ADR-0010, docs/third-party-licensing.md) |
| D4 | Scanner installation | **Authorized 2026-12-02:** free, official, version-pinned scanners into a SAFE-managed directory; no sudo, global installs, Homebrew changes, paid services or model inference; 2 GiB budget (used about 0.8 GiB) |
| D3 | Claude account/billing configuration | **Deferred to M4.** No billable model probes or external inference in M1 (ADR-0016, BILL-01…08) |
| D5 | Claude subscription integration policy | **Unresolved; decided at the M4 gate** (ADR-0016, INT-01…04) |
| D6 | Publication | Open (M9) |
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

1. Read this file, then `docs/m1-implementation.md`, `docs/m2-implementation.md`, `docs/known-limitations.md`,
   `docs/milestone-roadmap.md` and `docs/acceptance-criteria.md`.
2. Do not start a milestone whose gate is not recorded as owner-approved in "Gate approvals".
3. Validate locally before changing anything: commands in `docs/development.md`.
4. Record every step in the ledger with its date and result.
