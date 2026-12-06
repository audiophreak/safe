# CLI reference (M1)

> **Superseded for users (v1.0.0).** The complete, current command reference is generated from the code:
> [manual/reference/cli.md](manual/reference/cli.md). This page is the M1 design-era reference, kept for history;
> statements below about commands that "do not exist yet" are outdated.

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

### `safe assess TARGET (--static | --simulate) [options]`
Creates (idempotently) and starts an assessment.

| Option | Default | Meaning |
|---|---|---|
| `--depth quick\|standard\|deep` | quick | Phase set (lifecycle §3); deep is limited to one at a time |
| `--static` | off | (M3) Real assessment with the sandboxed deterministic scanners: static analysis only (no AI review, no dynamic testing); final state COMPLETED_WITH_LIMITATIONS, `security_verdict` NOT_ASSESSED until M7 |
| `--simulate` | off | Engine-validation profile (simulated phases, no security analysis). Exactly one of `--static`/`--simulate` is required (exit 5 otherwise) |
| `--ref REF` | HEAD | Commit to snapshot (validated; resolved to a commit id at creation) |
| `--authorization FILE` | — | Authorization manifest (YAML); validated, hashed, recorded; expiry enforced |
| `--idempotency-key KEY` | derived | `[A-Za-z0-9._:-]{1,128}`; same key + same parameters returns the existing assessment; same key + different parameters → exit 6 |
| `--foreground` | off | Run the runner inside this process (headless/CI); Ctrl-C interrupts (resumable) |
| `--wait [--timeout S]` | off | Wait for a final state; exit code per table |
| `--strict` | off | Exit 8 for COMPLETED_WITH_LIMITATIONS |
| `--catalog ID[@VERSION]` | — | (M2) Pin an imported standards catalog version to the assessment (repeatable); without a version the newest imported **final** version is pinned |
| `--allow-draft-catalog` / `--allow-synthetic-catalog` | off | (M2) Drafts and synthetic test catalogs are pinned only with these flags |
| `--applicability-profile ID` | — | (M2) Bind a SAFE applicability profile (`safe standards profiles`); every catalog it selects must be pinned with `--catalog`; the whole profile is stored and immutable |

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

### `safe console [--port N] [--print-url]` and `safe console stop [--stop-assessments]` (M6)

One startup command and one shutdown command for the SAFE Console.

`safe console` does the following:

- initializes SAFE if needed;
- starts the loopback service detached, or reuses a running one;
- opens a one-time sign-in link in the default browser (`--print-url` prints it instead).

`safe console stop` stops the service. Assessments keep running unless `--stop-assessments` is given.
See [console-operations.md](console-operations.md).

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

### `safe target add PATH --name NAME --attest [--kind KIND] [--ref REF] [--image-ref TAG]` (M3 kinds)
`--kind` is `source_repository` (default), `git_revision` (`--ref` pinned to its commit; a moved tag
is refused later), `artifact` (a file or bundle such as an `.app`; content-tree SHA-256) or
`container_image` (an OCI image layout directory; `--image-ref` names the tag; manifest digest).
The identity is re-verified when an assessment is created and again immediately before it runs;
any change is refused (exit 6, `target_identity_changed`) and recorded.

### `safe plan TARGET [--depth D] [--capability C …] [--policy P1] [--json]` (M3)
Shows the effective plan before an assessment: every capability either runs or is NOT TESTED with
its reason, and the scanners each phase runs at the chosen depth.

### `safe tools list [--json]` / `safe tools install (ID … | --all)` (M3)
Inventory of the pinned scanners and data (installed and verified, licence, network behaviour) and
owner-run installation from official sources with SHA-256 verification into the SAFE tools
directory (`SAFE_TOOLS_DIR` overrides). See [scanner-inventory.md](scanner-inventory.md).

### `safe scans list ASSESSMENT [--json]` (M3)
Every scanner run: tool and version, outcome (`succeeded_findings`, `succeeded_clean`, `partial`,
`tool_error`, `timeout`, `cancelled`, `unsupported`, `unavailable`, `containment_unavailable`,
`not_authorized`), reason and coverage.

### `safe findings list ASSESSMENT [--json]` / `safe findings export ASSESSMENT --format json|sarif [--output FILE]` / `safe findings import-sarif ASSESSMENT FILE` (M3)
Normalized, deduplicated findings with kind, severity, location, validated CWE, CVE and CVSS
(publisher vectors only). The SARIF export is validated against the official SARIF 2.1.0 schema.
Imported SARIF is validated and recorded only as scanner observations.

### `safe standards list [--json]` (M2)
Committed catalog descriptors (all hash-pinned) and imported catalog versions.

### `safe standards import ID (--from-file FILE | --component NAME=FILE … | --fetch | --builtin)` (M2)
Imports a catalog after verifying its SHA-256 against the descriptor. Refuses unpinned descriptors
(exit 5, `catalog_unpinned`), hash mismatches (exit 6, `catalog_hash_mismatch`, logged), item-count
mismatches (exit 2) and a different artifact under an already imported version (exit 6). `--fetch`
downloads over HTTPS from allowlisted official hosts only (an explicit owner action). `--builtin`
imports a SAFE-authored catalog shipped with SAFE (`safe-macos-native-baseline`,
`safe-shell-launchagent-baseline`). Installation is crash-safe: an interrupted install is moved to
`<state>/standards/.quarantine` on the next import, never deleted.

### `safe standards coverage ASSESSMENT --catalog ID [--max-level N] [--format summary|json|csv] [--output FILE] [--json]` (M2)
Coverage of a catalog pinned by the assessment. The selection is the assessment's bound
applicability profile if it has one (then `--max-level` is refused), else the cumulative `--max-level`
(default: all levels). `summary` prints the denominators and counts; `json` and `csv` are
deterministic exports with a binding block (snapshot, manifest, catalog pin, profile) in JSON and
formula-injection-safe cells in CSV. `--output` creates a new private file and never overwrites. In
M2 there are no verification sources, so every applicable requirement is NOT TESTED.

### `safe standards exclude ASSESSMENT CATALOG REQUIREMENT --justification TEXT` (M2)
Records an owner NOT APPLICABLE decision (justification ≥ 10 characters; immutable).

### `safe standards uncertain ASSESSMENT CATALOG REQUIREMENT --reason TEXT` (M2)
Records that a requirement's applicability cannot be decided yet. It stays in the denominator
(NOT TESTED, applicability `uncertain`) until a NOT APPLICABLE decision resolves it.

### `safe standards verify [--json]` (M2)
Re-hashes every installed catalog (original artifact and normalized catalog) against the database;
exit 6 (`catalog_tampered`) when anything differs.

### `safe standards licences [--json]` (M2)
Licence, attribution, redistribution terms, authority (official or SAFE-authored) and source
revision of every catalog SAFE knows.

### `safe standards profiles [--json]` (M2)
SAFE-authored applicability profiles (`web-asvs-l1`, `web-asvs-l2`, `web-asvs-l3`,
`macos-native-app`). Bind one with `safe assess … --applicability-profile ID`; its catalogs must be
pinned with `--catalog`. The whole profile is stored with the assessment.

### `safe standards cwe CWE-ID [--version V] [--json]` (M2)
Checks a CWE id against an imported CWE release: weaknesses only (groupings and views refused),
deprecated entries refused with the ids MITRE's deprecation text cites, and MITRE's mapping
guidance applied (Prohibited refused, Discouraged warned, Allowed-with-Review flagged).

### `safe standards cvss VECTOR [--json]` (M2)
Scores a CVSS v4.0 vector deterministically with the imported FIRST reference tables (exit 3 when the
tables are not imported).

### `safe schemas export [--dir DIR] [--check]` (M2)
Writes the JSON Schemas (draft 2020-12) generated from the Pydantic models; `--check` reports drift
and exits 1 when any schema file is missing, stale or unexpected.

### `safe ai …` (M4) — AI sessions

Real inference is disabled by default. `fake` (offline, **simulated**) and `manual`
(owner-operated) work out of the box; see [ai-billing-policy.md](ai-billing-policy.md) and
[ai-data-disclosure-policy.md](ai-data-disclosure-policy.md).

| Command | Purpose |
|---|---|
| `safe ai policy show TARGET` / `safe ai policy set TARGET --mode M [--retention R] [--prohibit C …] [--exclude GLOB …] [--authorized-by W --authorized-at D] [--note T]` | Per-target disclosure policy (default `disabled`) |
| `safe ai providers [--json]` | Availability, enablement, billing class and authorization of each provider; routes; budget. Runs nothing |
| `safe ai start ASSESSMENT [--provider P] [--depth standard\|deep] [--route ROLE=PROVIDER:MODEL:EFFORT …]` | Build context and disclosure manifest for a completed static assessment (nothing is sent) |
| `safe ai manifest SESSION` | Exactly what may be transmitted: chunks with hashes, exclusions, redactions, routes, estimate |
| `safe ai approve SESSION --manifest-sha256 HASH` | Approve that exact manifest |
| `safe ai run SESSION` | Run automatic units in the foreground; Ctrl-C cancels and keeps the checkpoint |
| `safe ai export SESSION` / `safe ai import SESSION FILE` | Manual workflow: private request bundle under the assessment's `ai/exports/`; validated result import |
| `safe ai status SESSION` / `safe ai list [ASSESSMENT]` | Session state, units, findings by status, limitations, ledger |
| `safe ai stop SESSION` / `safe ai resume SESSION [--route …] [--retry-failed]` | Cancel; resume after an owner decision (changed routes or context need re-approval) |
| `safe ai findings SESSION` | AI findings with engine-assigned status (`ai_suspected`, `source_supported`, `challenge_rejected`, `rejected_invalid_evidence`) |
| `safe ai ledger [SESSION]` | Estimate / provider-reported / verified-billed (always empty in M4) amounts by billing class |

Exit codes follow the table above: an authorization or policy refusal exits 4, and an invalid
transition exits 6 (conflict).

### `safe runtime …`, `safe dynamic …`, `safe approvals …` (M5) — dynamic testing

Targets run only in SAFE-owned, verified container replicas (or manifest-named staging
destinations). Proposals come from the deterministic synthetic provider. Design:
[ADR-0024](adr/0024-container-runtime-isolation.md), [ADR-0025](adr/0025-dynamic-execution-policy-and-approvals.md).

| Command | Purpose |
|---|---|
| `safe runtime check [--json]` | Docker engine and pinned image presence (no pulls); native macOS preflight; VM feasibility and blockers; available and unavailable operations |
| `safe runtime recover` | Tear down environments of ended sessions and SAFE-labelled orphans of this installation |
| `safe runtime tools status [--json]` | (M6) Browser and ZAP tool images: image id matches the receipt, versions, licences, sizes; Playwright availability |
| `safe runtime tools install [safe-browser\|safe-zap\|all]` | (M6) Owner-authorized build of the pinned tool images (integrity-verified downloads; the only networked SAFE build) |
| `safe runtime tools remove TOOL` | (M6) Remove a SAFE tool image (label-verified) and its receipt |
| `safe dynamic start ASSESSMENT --runtime-spec SPEC.yaml --manifest MANIFEST.yaml [--policy P1…P5]` | Validate the manifest (v2); build the replica offline from the snapshot; verify isolation (static and probe); record the baseline and replica comparison |
| `safe dynamic run SESSION [--rounds N]` | Adaptive rounds in the foreground. Ctrl-C stops dispatch; terminal states clean the environment up |
| `safe dynamic status SESSION` / `safe dynamic list [ASSESSMENT]` | Actions with policy decisions, findings with validation state and production applicability, approvals, limitations |
| `safe dynamic stop SESSION` / `safe dynamic finish SESSION --without-pending` / `safe dynamic resume SESSION` | Stop (no further dispatch); finish without pending validations; resume an interrupted session on a fresh replica |
| `safe dynamic correlate SESSION` | Correlate runtime-confirmed findings with static and AI findings (basis, strength, assumption) |
| `safe approvals list [--session S] [--state PENDING]` | Requests with action, parameters, effects, side effects, data modification, limits, expiry and binding hash |
| `safe approvals approve ID --confirm HASH12` | Approve exactly this validation (typed binding-hash prefix) |
| `safe approvals report-only ID` / `deny ID` / `stop ID` / `revoke ID` | The other owner decisions |

Policy or authorization refusals exit 4; invalid transitions exit 6.

### Reports and governance (M7)

| Command | Purpose |
|---|---|
| `safe report ASSESSMENT [--format all\|json,sarif,md,html,csv] [--profile private\|shareable] [--out DIR] [--redact TERM]… [--json]` | Write local reports with a SHA-256 manifest (never uploaded; docs/reporting.md) |
| `safe verify ASSESSMENT [--json]` | Re-hash evidence, recorded exports and the governance audit chain; exit 4 on tampering |
| `safe gate evaluate ASSESSMENT [--record] [--json]` | Release decision under the effective policy; `--record` stores it as the owner's decision (audited) |
| `safe gate policy [--validate FILE] [--json]` | Show the effective policy (id, version, SHA-256) or validate an owner policy file |
| `safe findings disposition ASSESSMENT REF false_positive\|fix_claimed\|reopened --reason TEXT` | Operator disposition with history |
| `safe risk accept ASSESSMENT --ref REF… --justification … --compensating …… --residual-risk … --expires ISO --review-by ISO` | Owner risk acceptance bound to the target version |
| `safe risk list [--target ID]` / `safe risk review ID --note …` / `safe risk revoke ID --reason …` | Acceptance lifecycle (reviews never extend) |
| `safe remediation list [--target ID]` / `safe remediation verify REM --with ASSESSMENT` | Fix verification only with passing re-test evidence (exit 7 unless `fixed_verified`) |

Static assessments created from the API or console accept `capabilities` (per-discipline selection; deselected
disciplines are NOT TESTED). The console can also create assessment groups (one linked assessment per target
with a role).

### `safe version [--json]`
Version, milestone, interchange schema version, Python, SQLite and platform facts.

## Script example

```bash
id=$(uv run safe assess example-app --simulate --depth quick --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["assessment_id"])')
uv run safe status "$id" --watch
uv run safe logs "$id" --json > events.jsonl
```
