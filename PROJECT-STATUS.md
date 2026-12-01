# SAFE — Project status and progress ledger

SAFE (Security Assessment Framework for Everyone; working title in the M0 brief: ASAF) is an
open-source, locally hosted application security assessment platform. This file is the durable,
public-safe ledger that lets any session resume after context compaction or interruption.
Owner-private facts (target details for private repositories, account and host specifics) are
kept outside this repository in the owner's private planning notes
(`~/SecurityAssessments/planning/`).

## Current state

| Item | Value |
|---|---|
| Current milestone | **M0 — Architecture and requirements** |
| M0 state | Deliverables complete; **awaiting owner acceptance at the M0 gate** |
| Next milestone | M1 — Core assessment engine (**not started; requires owner approval**) |
| Version | 0.0.0 (no released software; documentation only) |
| Remote repository | Not created. Intended: `audiophreak/application-security-framework` (public) |
| Publication | Not authorized; blocked until public-release checks pass and the owner approves |

## Gate approvals

| Milestone | Owner decision | Date |
|---|---|---|
| M0 | Pending | — |

## M0 progress ledger

| Date | Step | Result |
|---|---|---|
| 2026-12-01 | Read-only discovery of the owner's related projects (Developer Platform repos, Claude Status, Target B); one project excluded by instruction | Done — `docs/requirements.md` §2 |
| 2026-12-01 | Read-only toolchain inventory (no installs) | Done — `docs/scanner-strategy.md` §2 |
| 2026-12-01 | Claude Code CLI capability/auth inspection; one minimal model probe | Done — `docs/ai-assessment-architecture.md` §3.1 |
| 2026-12-01 | Standards verification against authoritative sources | Done — `docs/standards-strategy.md` §2 |
| 2026-12-01 | Repository skeleton, governance files, architecture docs, 12 ADRs | Done |
| 2026-12-01 | Private-detail scrub (private target, account and host facts moved to private notes) | Done |
| 2026-12-01 | Public-release check (`tools/public_release_check.py`), local Git init and initial commit | See final M0 report / `git log` |

## Verified facts (2026-12-01)

- Claude Code CLI 2.1.326 provides the flags SAFE's design relies on (`--safe-mode`,
  `--restricted`, `--tools`, `--json-schema`, `--effort`, stream-json I/O, session IDs).
- `--bare` never reads OAuth/keychain (API key only); `--safe-mode` keeps auth.
- `claude-fable-5-2` was served to a `claude -p` probe (effective model reported in `modelUsage`).
- Installed scanners: gitleaks, shellcheck only.
- Standards baseline: ASVS 5.0.0, OWASP Top 10:2025, API Top 10 2023, WSTG 4.2, CWE Top 25 2025,
  CVSS 4.0, SSDF 1.1 final (1.2 draft only), SLSA 1.2, CycloneDX 1.7, SARIF 2.1.0, MASVS 2.1.0.

## Open owner decisions

See `docs/milestone-roadmap.md` §"Owner decisions": D1 name, D2 licence, D3 Claude account/plan
and Fable spend authorization, D4 scanner installation, D5 policy risk acceptance, D6 publication.

## Assumptions

- Single user, single Mac, loopback-only service; no multi-tenant requirements in v1.
- The owner installs scanners (or approves an installation step) at M3.
- Real-world targets are assessed only from M10/M12 onward, from isolated snapshots.

## Resumption instructions

1. Read this file, then `docs/milestone-roadmap.md` and `docs/acceptance-criteria.md`.
2. Do not start a milestone whose gate is not recorded as owner-approved in "Gate approvals".
3. Record every step in the ledger table with its date and result.
