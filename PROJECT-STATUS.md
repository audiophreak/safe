# SAFE — Project status and progress ledger

SAFE (Security Assessment Framework for Everyone) is an open-source, locally hosted application
security assessment platform. This file is the durable, public-safe ledger that lets any session
resume after context compaction or interruption. Owner-private facts (host specifics, account
details, private targets) are kept outside this repository in `~/SecurityAssessments/planning/`.

## Current state

| Item | Value |
|---|---|
| Current milestone | **M1 — Core assessment engine** |
| M1 state | Implemented and locally validated; **awaiting owner review at the M1 acceptance gate** |
| Next milestone | M2 / M3 (not started; requires owner approval) |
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
| M1 | Pending (acceptance gate) | — |

## Owner decisions

| ID | Decision | Status |
|---|---|---|
| D1 | Naming as above; repository `audiophreak/safe`; keep workspace name during M1 | Decided 2026-12-01 (ADR-0001) |
| D2 | Apache-2.0; third-party licences reviewed separately | Decided 2026-12-01 (ADR-0010, docs/third-party-licensing.md) |
| D3 | Claude account/billing configuration | **Deferred to M4.** No billable model probes or external inference in M1 (ADR-0016, BILL-01…08) |
| D4 | Scanner installation method | Open (M3) |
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

1. Read this file, then `docs/m1-implementation.md`, `docs/known-limitations.md`,
   `docs/milestone-roadmap.md` and `docs/acceptance-criteria.md`.
2. Do not start a milestone whose gate is not recorded as owner-approved in "Gate approvals".
3. Validate locally before changing anything: commands in `docs/development.md`.
4. Record every step in the ledger with its date and result.
