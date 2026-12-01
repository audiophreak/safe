# Naming (D1) and the planned workspace migration

## Final naming (ADR-0001)

| Item | Value |
|---|---|
| Product / full name | SAFE — Security Assessment Framework for Everyone |
| CLI | `safe` |
| Web interface | SAFE Console |
| Python distribution / import package | `safe-assessment-framework` / `safe_framework` |
| Intended public repository | `audiophreak/safe` (not created; no push or publication authorized) |
| Runtime state / private evidence | `~/Library/Application Support/SAFE` / `~/SecurityAssessments` |

## Current workspace

M1 is developed in `~/Developer/application-security-framework` (owner instruction: do not rename
during M1). Nothing in the repository depends on the directory name: code, tests and docs use
relative paths, and runtime state lives outside the repository.

## Controlled migration to `~/Developer/safe` (future, owner-approved step)

1. Preconditions: clean working tree (`git status`), no running SAFE service (`safe status
   --service` → not running), no active assessments (`safe status`).
2. Close Claude Code / editor sessions that use the old path (session association is path-based).
3. Move the directory in one operation: `mv ~/Developer/application-security-framework ~/Developer/safe`
   (same filesystem; atomic rename; no copy, no deletion).
4. Recreate the project-local environment: `cd ~/Developer/safe && uv sync --locked` (the `.venv`
   contains absolute paths and is not portable).
5. Re-register nothing: runtime state and evidence are outside the repository and unaffected.
6. Validate: `uv run pytest -m "not slow"`, `python3 tools/public_release_check.py --history`.
7. When the GitHub repository is created as `audiophreak/safe`, add the remote then (separate,
   explicitly authorized step).
8. Record the migration in `PROJECT-STATUS.md`.

Rollback: rename back (`mv ~/Developer/safe ~/Developer/application-security-framework`) and
`uv sync --locked`.
