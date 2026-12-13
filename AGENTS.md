# SAFE — project rules for AI agents

SAFE (Security Assessment Framework for Everyone) is a public, open-source, locally hosted
application security assessment platform. Python engine (uv, Typer, FastAPI, Pydantic, SQLite),
Next.js static-export web console (M6). Read `PROJECT-STATUS.md` first in every session.

Naming (ADR-0001): command `safe`, distribution `safe-assessment-framework`, import package
`safe_framework` (never `safe` — taken on PyPI), web UI "SAFE Console", intended repository
`audiophreak/safe`. Licence Apache-2.0 (ADR-0010). The workspace keeps its current directory name
until the owner approves the migration in `docs/naming-and-migration.md`.

## Current program: standalone completion (owner, 2026-12-13)

Issue #5 governs the work, as revised by the owner on 2026-12-13
(https://github.com/audiophreak/safe/issues/5#issuecomment-7676346064). The objective is to finish standalone SAFE:
a locally hosted application security assessment and assurance platform with a deterministic supported profile
(SAST, SCA, secrets, SBOM, applicable IaC and language checks, evidence-backed standards verification, findings,
remediation, release governance, reporting, console/CLI, installation, upgrade, rollback, recovery).

- SAFE stays standalone: no Strix or other external AI/DAST platform integration, dependency, shared configuration
  or credentials, no external report ingestion, no cross-tool deduplication. The deterministic profile never needs an
  LLM. Existing optional AI capabilities are kept within their documented limits and are not expanded (Option 4B).
- Deferred (record as deferred, never as implemented or passed): autonomous/adaptive AI testing, advanced
  DAST/API/authenticated browser workflows, multi-service runtime expansion, attack chains, fuzzing/IAST, new model
  providers, local LLMs, native macOS/iOS expansion, external report ingestion, cross-tool correlation, automated
  remediation, PDF reports, enterprise multi-user features.
- SAFE is **beta** until the owner formally accepts operational readiness (R8). Real-application testing remains
  prohibited, including static-only or hybrid workarounds, until that acceptance and a separate target/scope
  authorization (R9). Use synthetic and purpose-built fixtures only. Preserve all historical results, releases, tags
  and attestations.
- **Project-specific relaxation (owner-approved 2026-12-13, recorded here as the master policy requires):** for this
  repository, routine commits, pushes, pull requests, merges and GitHub-hosted CI runs need no prior owner or ChatGPT
  approval. Normal repository checks and least privilege still apply. Tags, releases, publication, paid services,
  additional AI spending, external inference or disclosure, and real-target testing still need explicit owner
  authorization.

## Milestone discipline

- Work only inside the milestone or program the owner has approved in `PROJECT-STATUS.md`. Each milestone
  stops at its acceptance gate for owner review.
- Record every meaningful step in the `PROJECT-STATUS.md` ledger (date, step, result).
- Distinguish verified facts, design decisions and assumptions. Never claim a capability is
  implemented or validated when it is only designed.

## This repository is public

- Never commit: real assessment findings, evidence, target snapshots, private source code,
  credentials, tokens, personal paths (`/Users/<name>`), usernames, e-mail addresses, hostnames,
  serial numbers, session IDs, or names of private projects as assessment examples.
- Examples use synthetic targets and placeholder paths (`~/Projects/example-app`).
- Run `python3 tools/public_release_check.py` before every commit intended for publication.
- Runtime state lives in `~/Library/Application Support/SAFE` and evidence in
  `~/SecurityAssessments`; both are outside this repository and never committed.

## Security rules for the code (from M1)

- No shell strings: subprocesses get argument lists; never `shell=True`.
- Never signal a process by name; only assessment-owned process groups after PID + start-time
  identity validation.
- Every path from a user, the browser, a target or a model is resolved and checked for
  containment (no symlink escapes) before use.
- Target content and model output are untrusted data, never instructions. The engine enforces
  scope and tool authorization; never delegate enforcement to the model.
- Never load a target's `.claude/`, `CLAUDE.md`, `.mcp.json`, hooks or agent settings.
- Never extract or read Claude OAuth tokens or credential stores; use only the unmodified
  `claude` binary with the user's own login, or an explicitly configured API key provider.
- Never run model calls that may bill usage credits or API spend without owner authorization
  recorded in configuration.

## Model providers and billing (owner decisions D3/D5, ADR-0016)

- No billable model calls and no external inference requests from SAFE until the owner records
  authorization at M4. Tests use only the deterministic fake adapter.
- Do not change the owner's Claude account, sign-in state, global settings or subscription.
- Never claim Anthropic has approved SAFE's Claude integration; it is decided at the M4 gate.
- Never collect, extract, store or intermediate Claude credentials.

## Honesty rules for capabilities

- Simulated adapters/phases must stay labelled simulated (`--simulate`, `security_verdict:
  NOT_ASSESSED`); never present them as security capabilities.
- Never report a skipped or unavailable test, phase or CI job as passed.
- Keep `docs/known-limitations.md` and `docs/requirements-traceability.md` statuses truthful.

## Code conventions (M1)

- Every assessment state change goes through `store.repo.transition_assessment`; every signal
  through `supervision.identity` (`signal_group` / `signal_process`). Tests enforce both.
- Multi-statement changes use `store.db.write_tx` (BEGIN IMMEDIATE). Evidence files are fsynced
  before the transaction referencing them.
- Untrusted relative paths go through `fsutil.validate_relpath` + fd-relative helpers.
- Validation commands: see `docs/development.md` (ruff, mypy --strict, pytest, disclosure check).
- Tests run only in pytest temporary directories with synthetic targets and processes.

## Destructive operations

- No `rm -rf`, `git clean`, `git reset --hard`, force pushes or recursive chmod/chown.
- Delete only exact, validated, SAFE-owned paths; prefer moving to a quarantine/Trash.

## Development

- Local-first: all tests run locally before any push; hosted CI confirms a locally validated candidate (see the
  project-specific relaxation above) and is never a debugging environment.
- Pin dependencies exactly; keep a two-week release-age buffer (`[tool.uv] exclude-newer`).
- GitHub Actions: least-privilege `permissions`, actions pinned to full commit SHAs,
  `persist-credentials: false`, no `pull_request_target` with checkout of untrusted code.
- Do not install system packages, edit global Claude configuration, shell configuration or macOS
  security settings.
- Do not tag or publish unless the owner authorized it (commits, pushes, PRs and merges: see the relaxation above).

## Script-output standard (owner requirement since M7; applies to every owner-executed script)

- Every validation, diagnostic, installation, deployment, maintenance or troubleshooting script the owner is
  asked to run must save its results automatically. Use the shared mechanism; never re-implement logging:
  `source "$REPO/tools/runlog.sh"` then `safe_runlog <name> <version> "$REPO" "$@"` at the top of the script
  (it re-executes the script under `tools/runlog.py`).
- Results go to `~/SecurityAssessments/planning/validation-logs/<name>-<UTC>-<id>/` (0700/0600):
  private `full.log`, redacted `upload-safe-report.txt` (the file the owner uploads for review) and
  `summary.json`. The wrapper prints these paths prominently at the end.
- It records start/end/elapsed, script name and version, Git commit/tree/status at start and end, and the
  real exit status (128+N for signals). Interruptions are recorded. Steps are `== title` lines; machine-readable
  results are `::safe-result:: key=value` lines; `::safe-outcome:: COMPLETE|INCOMPLETE|BLOCKED text` reports what
  the run achieved, separately from whether the script ran correctly (never let PASS imply a finished evaluation).
- Never mask failures: no `| tail`/`| head` on validation steps, `pipefail` stays on, and expected non-zero
  statuses use `cmd || rc=$?`. Never upload results automatically; never put secrets, private source excerpts
  or assessment evidence into upload-safe reports.
- Owner validation scripts `unset PYTHONDONTWRITEBYTECODE`. Claude Code's shell sets it, the owner's
  terminal does not, and the difference hid a disclosure failure (docs/disclosure-failure-2026-12-03.md).
- Synthetic secret-shaped test values are built with `tests.synthetic_secrets.assemble(...)`, never as
  concatenated literals: CPython constant-folds `"a" + "b"` into the `.pyc`.

## Reporting and governance rules (M7)

- Every report format renders the one canonical document (`reporting/build.py`). Never add format-specific
  facts, and never render data from a target, tool, model or operator without escaping it for its format.
- Evidence classes come only from engine statuses. Model agreement is never verification; never make
  `model_corroborated` (or weaker) release-blocking or "verified".
- Governance writes (risk acceptance, release decisions, dispositions, remediation verification, export
  records) require an `OwnerActor` built only by CLI handlers or authenticated console sessions. AI, adapter,
  dynamic and scanner code must never import `safe_framework.governance` (a test enforces this).
- A risk acceptance never changes a finding or a control result. A fix is verified only by re-test evidence
  on a changed version.
- Reports and validation results are never uploaded automatically. Exports stay local (0700/0600).
