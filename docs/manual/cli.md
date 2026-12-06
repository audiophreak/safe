# The `safe` command

The CLI and the SAFE Console share one engine, state model and authorization layer. Everything the console does,
the CLI can do, plus AI sessions and dynamic sessions. The complete list of commands and options is in the
[CLI reference](reference/cli.md), generated from the code.

## Conventions

- **JSON output.** Most commands accept `--json`: one JSON document on stdout; errors as
  `{"error": {"code", "message"}}`; human diagnostics on stderr. Use it for scripting.
- **Redaction.** All output is redacted: tokens, secret-shaped strings and your home path.
- **Global options** come before the command: `safe --state-dir DIR --evidence-dir DIR COMMAND …`, or use
  `SAFE_STATE_DIR` and `SAFE_EVIDENCE_DIR`.
- **Identifiers.** Assessments are `asm_…`; targets accept their name or id.
- **Idempotency.** `safe assess` is idempotent for the same target and settings (`--idempotency-key` makes it
  explicit), so a retried command never starts a second assessment.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | General error (including a stop whose cleanup could not be verified) |
| 2 | Usage or validation error (bad option, invalid configuration, invalid path, missing confirmation flag) |
| 3 | Not found (target, assessment, running service) |
| 4 | Authorization required or denied (path containment, expired manifest, missing attestation, launch rejected) |
| 5 | Prerequisite missing (not initialized, insufficient disk, Git missing; `safe doctor`: a mandatory check failed) |
| 6 | Conflict (invalid state transition, idempotency conflict, Deep lock, capacity, port in use, service already running, changed snapshot; `safe verify` found an integrity violation) |
| 7 | A waited assessment ended `FAILED`, `INTERRUPTED` or `STOPPED` |
| 8 | Completed with limitations and `--strict` was given |
| 130 | Interrupted by Ctrl-C (a background assessment keeps running) |

JSON errors carry a stable `code`, for example `validation_error`, `not_found`, `authorization_denied`,
`prerequisite_missing`, `insufficient_storage`, `conflict`, `invalid_transition`, `integrity_violation`.

## Command groups

| Group | Purpose | Chapter |
|---|---|---|
| `safe doctor`, `init`, `self-test`, `version` | Environment, initialization and installation checks | [Installation](installation.md) |
| `safe console`, `serve`, `open`, `shutdown`, `status`, `logs` | Service and status | [Startup and shutdown](startup-shutdown.md) |
| `safe target …` | Register and manage authorized targets | [Targets and authorization](targets-and-authorization.md) |
| `safe plan`, `assess`, `stop`, `resume` | Assessments | [Assessment lifecycle](lifecycle.md) |
| `safe tools …`, `safe scans list` | Pinned scanners and their runs | [Scanners](scanners.md) |
| `safe standards …`, `safe schemas export` | Catalogs, coverage, CVSS, CWE | [Standards](standards.md) |
| `safe ai …` | AI sessions, disclosure policies, manual workflow, usage ledger | [AI providers](ai-providers.md) |
| `safe runtime …`, `safe dynamic …`, `safe approvals …` | Isolation, replicas, dynamic sessions and approvals | [Dynamic testing](dynamic-testing.md) |
| `safe findings …` | Findings, SARIF import/export, dispositions | [Findings and severity](findings.md) |
| `safe report`, `safe verify` | Reports and integrity | [Evidence](evidence.md) |
| `safe gate …`, `safe risk …`, `safe remediation …` | Release decision and governance | [Release gates](release-gates.md), [Remediation](remediation.md) |
