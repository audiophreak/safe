# CLI reference (M1)

Status: **implemented and tested in M1.** Commands not listed here (`discover`, `plan`, `scan`,
`review`, `report`, `verify`, `gate`, `approve`, `accept-risk`, `standards`, `backup`, `data purge`,
`service install-agent`) are designed in [cli-design.md](cli-design.md) and **do not exist yet**.

Run from a checkout with `uv run safe …` (or install the wheel and run `safe …`).

## M1 is an engine milestone — read this first

SAFE M1 contains **no scanners and no AI providers**. `safe assess` therefore refuses to run unless
you pass `--simulate`, which runs a deterministic *engine-validation* profile: preflight and
snapshot are real; every analysis phase is simulated with synthetic workers; dynamic testing is
reported NOT TESTED. Every status, event and outcome is labelled simulated and the security verdict
is always `NOT_ASSESSED`. A simulated run says nothing about the security of the target.

## Global options

| Option | Env var | Meaning |
|---|---|---|
| `--state-dir PATH` | `SAFE_STATE_DIR` | Private state directory (default macOS `~/Library/Application Support/SAFE`, Linux `$XDG_STATE_HOME/safe`) |
| `--evidence-dir PATH` | `SAFE_EVIDENCE_DIR` | Private evidence directory (default `~/SecurityAssessments`) |
| `--version` | | Print `safe <version>` and exit 0 |

Every command accepts `--json`: one JSON document on stdout (errors as `{"error": {"code", "message"}}`),
human diagnostics on stderr. All output is redacted (tokens, secrets, home paths).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | General error (including a stop whose cleanup could not be verified) |
| 2 | Usage or validation error (bad option, invalid config, invalid path, missing confirmation flag) |
| 3 | Not found (target, assessment, running service) |
| 4 | Authorization required or denied (path containment, expired manifest, launch rejected) |
| 5 | Prerequisite missing (not initialized, `--simulate` absent, insufficient disk, git missing) |
| 6 | Conflict (invalid state transition, idempotency conflict, Deep lock, capacity, port in use, service already running, changed snapshot) |
| 7 | Waited assessment ended `FAILED`, `INTERRUPTED` or `STOPPED` |
| 8 | Completed with limitations and `--strict` given |
| 130 | Interrupted by Ctrl-C (the background assessment keeps running) |

Codes 10–12 (gate decisions) are reserved for `safe gate` (M7).

## Commands

### `safe doctor [--json]`
Read-only checks: Python, platform/arch, SQLite, process inspection, git, configuration validity,
state/evidence directory ownership and modes, database mode, disk space vs quota, service status or
port availability, `safe` on PATH, scanner presence (informational; not used in M1), Claude Code CLI
presence (**located only, never executed**), enabled AI providers and paid-usage authorization.
Exit 5 when any mandatory check fails.

### `safe init [--json]`
Creates the state directory (`run/`, `logs/`, `backups/`), the evidence directory, a default
`config.yaml` (0600) and the migrated database (0600). Repeatable: a second run changes nothing.

### `safe target add PATH --name NAME --attest [--ai-allowed]`
Registers the **root** of a Git repository you are authorized to assess. Requirements: real
directory owned by you, not `/` or your home directory, not overlapping SAFE's private
directories, `--attest` given. The resolved path and its device/inode identity are recorded and
re-verified before every use. `safe target list | show REF | remove REF` (remove keeps history and
never touches the repository).

### `safe assess TARGET --simulate [options]`
Creates (idempotently) and starts an assessment.

| Option | Default | Meaning |
|---|---|---|
| `--depth quick\|standard\|deep` | quick | Phase set (lifecycle §3); deep is limited to one at a time |
| `--simulate` | off | **Required in M1** (see above) |
| `--ref REF` | HEAD | Commit to snapshot (validated; resolved to a commit id at creation) |
| `--authorization FILE` | — | Authorization manifest (YAML); validated, hashed, recorded; expiry enforced |
| `--idempotency-key KEY` | derived | `[A-Za-z0-9._:-]{1,128}`; same key + same parameters returns the existing assessment; same key + different parameters → exit 6 |
| `--foreground` | off | Run the runner inside this process (headless/CI); Ctrl-C interrupts (resumable) |
| `--wait [--timeout S]` | off | Wait for a final state; exit code per table |
| `--strict` | off | Exit 8 for COMPLETED_WITH_LIMITATIONS |
| `--catalog ID[@VERSION]` | — | (M2) Pin an imported standards catalog version to the assessment (repeatable); without a version the newest imported **final** version is pinned |
| `--allow-draft-catalog` / `--allow-synthetic-catalog` | off | (M2) Drafts and synthetic test catalogs are pinned only with these flags |

### `safe status [ID] [--service] [--watch] [--json]`
Without ID: lists assessments. With ID: state, reason, run epoch, **activity indicator**
(`active`, `active_no_recent_progress`, `suspected_stall`, `runner_missing`, `waiting_for_dependency`,
`stopping`, `interrupted`, …), counted work units ("N of M completed" — never a percentage or ETA),
phases with availability (implemented / simulated / NOT TESTED), runner identity and heartbeat age,
active workers, cleanup status, recent warnings and the outcome. Status first reconciles runner
liveness (a vanished runner is recorded as INTERRUPTED). `--service` reports the local service
(exit 3 if not running).

### `safe stop ID [--grace S] [--force --confirm-force] [--no-wait]`
Graceful: `STOP_REQUESTED` (no further dispatch, worker starts or model turns) → runner acknowledges
(`STOPPING`) → SIGINT to owned worker groups → grace → SIGTERM → `term_grace_seconds` → SIGKILL →
verification that no owned process remains → `STOPPED`. Force (requires `--confirm-force`): kills
the runner's process group and every owned worker group immediately (identity-validated). If cleanup
cannot be verified the command exits 1 and the assessment stays `STOPPING` with
`cleanup_status=unverified`.

### `safe resume ID [--retry-failed] [--revalidate] [--authorization FILE] [--foreground] [--wait]`
Resumes STOPPED / INTERRUPTED / FAILED (FAILED requires `--retry-failed`). Completed work units are
kept; interrupted or cancelled units re-run; preflight re-runs. The snapshot is re-verified file by
file; if it changed, resume is refused unless `--revalidate` (snapshot quarantined, all work re-run).
An expired authorization manifest requires a new one (`--authorization`). The recorded configuration
snapshot is used, not the current global configuration.

### `safe logs ID [--after SEQ] [--limit N] [--follow] [--json]`
Redacted event log in sequence order (JSON lines with `--json`).

### `safe serve [--port P] [--detach]`
Starts the local service on the configured loopback address (127.0.0.1 default). Refuses
non-loopback configuration (exit 2), a second instance for the same state directory (exit 6) and a
port already in use (exit 6; the owner of the port is never touched). `--detach` starts it in the
background and waits for `/api/v1/health`.

### `safe open [--start] [--print-url]`
Mints a one-time launch token (single use, 120 s) and opens `http://127.0.0.1:<port>/auth/launch#t=…`
with the system opener. `--print-url` prints the URL instead (the token is in the fragment only).

### `safe shutdown [--stop-assessments]`
Stops the service through the authenticated API (fallback: SIGTERM to the *recorded and
identity-validated* service process). Running assessments continue unless `--stop-assessments`.

### `safe self-test [--suite smoke] [--keep]`
Creates a temporary private SAFE home with a synthetic Git fixture and checks lifecycle, idempotency,
stop/resume determinism, snapshot containment and the API gateway; removes the temporary home
afterwards. Measures engine behaviour only — **not** security detection. `--suite full` arrives in M8.

### `safe standards list [--json]` (M2)
Committed catalog descriptors (pinned or **UNPINNED**) and imported catalog versions.

### `safe standards import ID (--from-file FILE | --component NAME=FILE … | --fetch)` (M2)
Imports an official artifact after verifying its SHA-256 against the descriptor. Refuses unpinned
descriptors (exit 5, `catalog_unpinned`), hash mismatches (exit 7, `catalog_hash_mismatch`), item-count
mismatches (exit 2) and a different artifact under an already imported version (exit 6). `--fetch`
downloads over HTTPS from allowlisted official hosts only; it is an explicit owner action.

### `safe standards coverage ASSESSMENT --catalog ID [--max-level N] [--json]` (M2)
Coverage matrix of a catalog pinned by the assessment. In M2 there are no verification sources, so
every applicable requirement is NOT TESTED; owner exclusions appear as NOT APPLICABLE.

### `safe standards exclude ASSESSMENT CATALOG REQUIREMENT --justification TEXT` (M2)
Records an owner NOT APPLICABLE decision (justification ≥ 10 characters; immutable).

### `safe standards cvss VECTOR [--json]` (M2)
Scores a CVSS v4.0 vector deterministically with the imported FIRST reference tables (exit 3 when the
tables are not imported).

### `safe schemas export [--dir DIR] [--check]` (M2)
Writes the JSON Schemas (draft 2020-12) generated from the Pydantic models; `--check` reports drift
and exits 1 when any schema file is missing, stale or unexpected.

### `safe version [--json]`
Version, milestone, interchange schema version, Python, SQLite and platform facts.

## Script example

```bash
id=$(uv run safe assess example-app --simulate --depth quick --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["assessment_id"])')
uv run safe status "$id" --watch
uv run safe logs "$id" --json > events.jsonl
```
