# SAFE — project rules for AI agents

SAFE (Security Assessment Framework for Everyone) is a public, open-source, locally hosted
application security assessment platform. Python engine (uv, Typer, FastAPI, Pydantic, SQLite),
Next.js static-export web console. Read `PROJECT-STATUS.md` first in every session.

## Milestone discipline

- Work only inside the milestone the owner has approved in `PROJECT-STATUS.md`. Each milestone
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

## Destructive operations

- No `rm -rf`, `git clean`, `git reset --hard`, force pushes or recursive chmod/chown.
- Delete only exact, validated, SAFE-owned paths; prefer moving to a quarantine/Trash.

## Development

- Local-first: all tests run locally before any push; GitHub Actions only at milestones.
- Pin dependencies exactly; keep a two-week release-age buffer (`[tool.uv] exclude-newer`).
- GitHub Actions: least-privilege `permissions`, actions pinned to full commit SHAs,
  `persist-credentials: false`, no `pull_request_target` with checkout of untrusted code.
- Do not install system packages, edit global Claude configuration, shell configuration or macOS
  security settings.
- Do not commit, push, tag or publish unless the owner authorized it.
