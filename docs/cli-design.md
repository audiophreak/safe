# CLI design

Status: M0 design, implemented progressively. Executable name: `safe` (owner decision D1). The
commands implemented in M1 and their exact behaviour are in [cli-reference.md](cli-reference.md);
everything else below is design only.

## 1. Conventions

- Typer application; every command supports `--json` (machine-readable, one JSON document on
  stdout; logs to stderr) and `--quiet`. JSON output schemas are published in `schemas/cli/`.
- The CLI talks to the running service via the local API (CLI token) when available, otherwise
  calls the engine directly (`--foreground` for long operations). Both paths use the same
  authorization and state transitions.
- Targets are referenced by registered **target ID or name**, never by ad-hoc paths, except in
  `safe target add PATH`.
- No interactive prompts when stdin is not a TTY; confirmations require explicit flags
  (`--yes`, `--confirm-force`) in scripts.

## 2. Exit codes

| Code | Meaning |
|---|---|
| 0 | Success (for `gate`: GO) |
| 1 | General error |
| 2 | Usage / validation error |
| 3 | Not found (target, assessment) |
| 4 | Authorization required or denied (approval pending, scope violation) |
| 5 | Prerequisite missing (`doctor` failures, tool missing, model unavailable) |
| 6 | Conflict (Deep lock held, idempotency conflict, invalid state transition) |
| 7 | Assessment ended `FAILED` / `INTERRUPTED` / `STOPPED` (when waiting for completion) |
| 8 | Completed with limitations (when `--strict`) |
| 10 | Gate: CONDITIONAL GO |
| 11 | Gate: NO-GO |
| 12 | Gate: INSUFFICIENT EVIDENCE |
| 130 | Interrupted by user (SIGINT) — the assessment itself is **not** stopped unless `--stop-on-interrupt` |

## 3. Commands

| Command | Purpose | Key inputs | Output | State effects / authorization |
|---|---|---|---|---|
| `safe doctor` | Read-only environment check: Python, disk, state dir perms, tools (path/version/arch), Claude CLI version + auth status + plan facts, ports, macOS permissions | `--profile`, `--json` | Check table, remediation hints | None |
| `safe init` | Create state/evidence dirs with secure modes, default config, catalog descriptors | `--state-dir`, `--evidence-dir` | Paths created | Writes only SAFE dirs |
| `safe target add/list/show/remove` | Register authorized repositories with attestation and AI data policy | `PATH`, `--name`, `--ai-allowed` | Target ID | Registration record |
| `safe discover TARGET` | Architecture discovery (static, no model unless `--ai`) | `--ref` | Detected stack, components, interfaces, suggested profiles | Creates a discovery record |
| `safe plan TARGET` | Dry-run plan: phases, work units, tools, models, spend class, gaps | depth, profiles, models | Plan document | None |
| `safe scan TARGET` | Deterministic phases only (Quick-like) | `--scanners` | Assessment ID | Creates assessment |
| `safe review TARGET` | AI review phases (requires model policy) | `--model`, `--effort` | Assessment ID | Creates assessment |
| `safe assess TARGET` | Full assessment at a depth | `--depth quick|standard|deep`, `--ref`, `--profile`, `--model-phase phase=model[:effort]`, `--authorization FILE`, `--idempotency-key`, `--foreground`, `--wait` | Assessment ID (+ final state with `--wait`) | CREATED→QUEUED… |
| `safe status [ID]` | Assessment/service status, phases, heartbeat, progress indicators | `--watch`, `--service` | Status | None |
| `safe stop ID` | Graceful stop | `--force --confirm-force`, `--grace SECONDS` | Final state | STOP_REQUESTED→… |
| `safe resume ID` | Resume from checkpoint | `--retry-failed-phase` | State | →QUEUED |
| `safe approve/reject REQUEST` | Answer approval requests | `--note` | Result | Records approval |
| `safe report ID` | Generate/export reports | `--format md|json|csv|html|sarif`, `--sanitized`, `--out` | File paths | Writes export |
| `safe verify` | Verify evidence integrity, manifest, catalogs; or remediation verification for a new commit | `--evidence`, `--remediation ID --ref COMMIT` | Verification result | Remediation creates a linked assessment |
| `safe gate ID` | Evaluate release policy | `--policy NAME` | GO/CONDITIONAL GO/NO-GO/INSUFFICIENT EVIDENCE + reasons | Records decision; never deploys |
| `safe accept-risk FINDING` | Record owner risk acceptance | `--rationale`, `--scope`, `--expires` | Record | Policy exception |
| `safe standards import/list/verify` | Catalog management | descriptor | Catalog versions | Writes catalogs |
| `safe self-test` | Runs fixture benchmark subset against current build | `--suite smoke|full` | Metrics vs thresholds | Uses fixtures only |
| `safe serve` | Start local service | `--port`, `--detach` | URL | Starts service |
| `safe shutdown` | Stop local service | `--stop-assessments` | — | Service only by default |
| `safe open` | Open console with fresh session | `--start` | URL opened | Session minted |
| `safe logs ID` | Redacted event/log stream | `--follow`, `--phase` | Events | None |
| `safe backup/restore` | Data backup/restore | `--to/--from` | Archive | — |
| `safe data purge` | Retention-driven deletion | `--assessment`, `--confirm` | Deleted list | Moves to Trash |

Refinements vs the brief: added `target`, `approve/reject`, `accept-risk`, `standards`, `logs`,
`backup/restore`, `data purge`, `service install-agent` because they are lifecycle-critical
operations that must have CLI equivalents of console actions.

## 4. Script integration example

```bash
id=$(safe assess example-app --depth standard --json --idempotency-key "$GIT_SHA" | jq -r .assessment_id)
safe status "$id" --watch --json > /dev/null   # returns when terminal
safe report "$id" --format sarif --sanitized --out reports/
safe gate "$id"; echo "gate exit: $?"
```
