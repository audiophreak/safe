# ADR-0001: Product name SAFE

- **Status:** Accepted (owner decision D1, 2026-12-01)
- **Date:** 2026-12-01 (proposed); 2026-12-01 (accepted at the M0 conditional acceptance)

## Context

The M0 brief used the working name ASAF ("Application Security Assessment Framework") and CLI
`asaf`. The owner named the product **SAFE — Security Assessment Framework for Everyone**. ASAF is
kept here only as the historical working title; it is not used in active materials.

## Decision

| Item | Value |
|---|---|
| Product | SAFE |
| Full name | Security Assessment Framework for Everyone |
| CLI executable | `safe` |
| Web interface | SAFE Console |
| Python distribution | `safe-assessment-framework` |
| Python import package | `safe_framework` |
| Intended GitHub repository | `audiophreak/safe` (public; not created) |
| Runtime state | `~/Library/Application Support/SAFE` (Linux: `$XDG_STATE_HOME/safe`) |
| Private evidence | `~/SecurityAssessments` |
| LaunchAgent label (M6+, optional) | `io.github.audiophreak.safe` |
| Local workspace | `~/Developer/application-security-framework` for M1; controlled migration to `~/Developer/safe` later (see [naming-and-migration.md](../naming-and-migration.md)) |

### Why not `safe` as the distribution/import name

Checked 2026-12-01 (read-only HTTP lookups, no registration):

- PyPI `safe` **exists** (an unrelated password-strength library, version 0.4, import name `safe`).
  Using `safe` as the import package would collide in any environment where it is installed.
- PyPI `safe-assessment-framework`, `safe-assess`, `safe-framework`, `safe-appsec`: not found (HTTP 404).
- Homebrew core formula `safe`: not found. Unrelated tools named `safe` may exist elsewhere
  (assumption, not verified); `safe doctor` therefore warns when another `safe` precedes SAFE on
  `PATH`.
- `github.com/audiophreak/safe`: HTTP 404 (absent **or** private; this does not prove availability).

Availability was observed, not reserved. No external publication claim is made; names are
re-checked immediately before M9 publication.

## Consequences

- Distribution and import names are distinctive; the short `safe` command stays.
- All active documentation, configuration, schemas and code use SAFE naming.
- The workspace directory keeps its M0 name during M1 (owner instruction); paths inside the
  repository are relative, so the later move to `~/Developer/safe` needs no code change.
