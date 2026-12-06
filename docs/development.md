# Development and local validation

SAFE is developed **local-first**: every change is validated on the development Mac before any
push. Hosted CI (`.github/workflows/ci.yml`) runs only on demand or for milestone/release tags.

## Prerequisites

- Python ≥ 3.13 (3.14 verified), `uv` (project-local `.venv`; no global installs), `git`.
- Optional: `gitleaks` for the disclosure check (mandatory for publication).

## Commands (from the repository root)

```bash
uv sync --locked                                   # project-local environment from uv.lock
uv run ruff check src tests tools                  # lint
uv run ruff format --check src tests               # formatting
uv run mypy                                        # mypy --strict over src/safe_framework
uv run pytest                                      # full suite (~2 min; spawns synthetic processes only)
uv run pytest -m "not slow"                        # fast subset
uv run pytest --cov --cov-report=term              # with branch coverage (includes subprocesses)
uv run safe schemas export --check                 # (M2) committed JSON Schemas match the models
python3 tools/public_release_check.py --history    # disclosure check: tree + history + commit metadata
uv run safe self-test                              # installation self-test (temporary SAFE home)
uv run --group docs zensical build --strict        # (M9) user manual (docs/manual -> site/, not committed)
uv run python tools/gen_manual_reference.py        # (M9) regenerate the CLI/config reference after CLI or config changes
```

## Release tooling (M9)

- `tools/release_dryrun.py`: reproducible double build, contents and disclosure checks, `SHA256SUMS`, clean install
  and self-test, upgrade from a pre-release database and rollback, CycloneDX SBOM, local provenance. Publishes nothing.
- `tools/release_install_check.py`: installs a wheel in a new, empty temporary home with a minimal environment and
  follows only the manual (doctor, init, self-test, scanners, a catalog over HTTPS, a quick static assessment,
  results, the service), then the manual's uninstall procedure, and checks nothing is left (AC-M9-02, AC-M9-05).
- `.github/workflows/release.yml`: on a `v*` tag, builds with the dry-run script, creates and verifies signed build
  provenance and SBOM attestations, and creates a **draft** GitHub release; `workflow_dispatch` is a rehearsal
  without attestations or release. The publication procedure is in docs/m9-release-readiness.md.

## Test environment rules

- Tests use pytest temporary directories for state, evidence and synthetic Git targets
  (`tmp_path_retention_policy = "failed"`), never `~/Library/Application Support/SAFE` or
  `~/SecurityAssessments`.
- Only synthetic processes are started and signalled; tests never touch unrelated processes.
- No network access other than loopback; no model provider is ever called.
- Warnings about unclosed resources fail the suite (`error::ResourceWarning`).

## Dependency policy

Exact pins in `pyproject.toml`, `uv.lock` committed, `[tool.uv] exclude-newer` two-week buffer.
Upgrade deliberately: raise `exclude-newer`, `uv lock --upgrade-package X`, re-run the full
validation, review [third-party-licensing.md](third-party-licensing.md).

## Commit hygiene

Run the disclosure check before every commit intended for publication. Never commit runtime state,
evidence, tokens, personal paths or real findings (see `CLAUDE.md`).

## M3 consolidated validation

`bash ~/Claude/safe-m3-validate.sh` runs every local gate in order:
- lint, format, `mypy --strict` and schema drift;
- the scanner inventory;
- the full test suite, including the real-scanner, official-artifact and CVSS differential tests;
- the wheel contents check;
- the disclosure check with full history;
- the self-test, the CLI honesty checks, and a check that no scanner processes are left running.

Real-scanner tests need `safe tools install --all`; official-artifact tests need the private
artifact directory. Without them those tests are skipped, and the skip reasons are printed.

## SAFE Console (M6)

The console source is in `console/` (Next.js static export). Node.js 26 and npm are needed only to
build it; SAFE never runs Node at runtime. `console/.npmrc` disables install scripts, saves exact
versions and pins the registry snapshot date.

```bash
cd console && npm ci                       # once (or when package-lock.json changes)
npm run lint && npm run typecheck && npm test && npm run format:check
npm audit signatures                       # registry signatures of all 637 packages
cd .. && python3 tools/build_console.py    # build, verify, install into safe_framework/service/console
python3 tools/build_console.py --check     # installed export equals a fresh build
```

Commit the regenerated `src/safe_framework/service/console/` together with the source change. The
CSP hashes are computed at serve time, so nothing else needs updating.

Test layers:

- `tests/test_m6_console.py`: in-process serving, CSP, authorization and read models;
- `tests/test_m6_console_e2e.py`: Playwright against a real `safe serve` process and the packaged
  export. It uses the SAFE-managed host headless shell in
  `~/Library/Application Support/SAFE/tools/playwright-browsers`, overridable with
  `SAFE_TEST_PLAYWRIGHT_BROWSERS`. Set `SAFE_M6_UI_EVIDENCE=<dir outside the repo>` to save
  screenshots;
- `tests/test_m6_runtime.py`: HTTPS replicas, relay, browser and ZAP adapters. They need Docker, the
  pinned base image and `safe runtime tools install all`.

Without those prerequisites the tests are **skipped and reported as NOT validated**, never as passed.

## M6 consolidated validation

`bash ~/Claude/safe-m6-validate.sh` records the commit and tree hash. It then runs:

- the Python gates;
- the frontend gates (lint, typecheck, Vitest, format, registry signatures);
- a check that the packaged export equals a fresh build;
- the full test suite, including Docker, browser, ZAP and console E2E;
- a coverage measurement;
- the wheel contents check, including the console export;
- a private-identifier scan of the wheel and packaged assets;
- the full-history disclosure check;
- the self-test;
- the storage budget measurement;
- a check that no SAFE-labelled Docker objects or SAFE processes are left.

## Script-output standard

Owner requirement (M7 assignment), mandatory for every script the owner is asked to execute.

**Mechanism.** One implementation, used by every script:

- `tools/runlog.py`: standard library only, tested by `tests/test_runlog.py`;
- `tools/runlog.sh`: the bash entry point.

```bash
REPO="${1:-$HOME/Developer/application-security-framework}"
source "$REPO/tools/runlog.sh"
safe_runlog safe-m7-validate 1 "$REPO" "$@"   # re-executes this script under tools/runlog.py
```

**Outputs.** Each run creates `~/SecurityAssessments/planning/validation-logs/<name>-<UTC timestamp>-<random>/`.
The directory is mode 0700 and every file is 0600.

| File | Content | Share? |
|---|---|---|
| `full.log` | Complete interleaved stdout/stderr exactly as shown live, plus private run metadata | Never (private diagnostic log) |
| `upload-safe-report.txt` | Status, Git binding, steps, machine-readable results, failure diagnostics and the complete redacted output | **Yes: the file to upload for review** |
| `summary.json` | Redacted structured summary: timing, script name/version, Git binding at start and end, exit status, signals, steps, failing step, `::safe-result::` values | Yes |

`LATEST-<name>.txt` in the logs directory holds the path of the newest report. Scripts may write further
machine-readable files (JUnit XML, coverage JSON, disclosure JSON) into `$SAFE_RUNLOG_DIR`.

**Guarantees.**

- **Exit status.** The wrapper exits with the script's real exit status, or 128+N if the script died from
  signal N. An interrupted run that returns 0 still exits non-zero.
- **Strict mode.** It turns on `set -Eeuo pipefail` and adds an ERR trap that records the failing command,
  line and status.
- **Interruption.** SIGINT, SIGTERM and SIGHUP are recorded and the results are written anyway. SIGTERM and
  SIGHUP are forwarded to the script; a terminal Ctrl-C already reaches it.
- **Stray background output.** If a background descendant keeps the output pipe open, the wrapper still
  finishes and records a warning.
- **Redaction.** Upload-safe outputs replace:
  - the home directory, the local username and hostname, and the Git name and e-mail;
  - private denylist terms (`~/SecurityAssessments/planning/disclosure-denylist.txt`);
  - secret-shaped strings, using the disclosure checker's patterns;
  - e-mail addresses outside reserved domains;
  - private, link-local and CGNAT IP addresses, and MAC addresses.
- **Nothing is uploaded automatically.**

**Script rules.**

- No `| tail` or `| head` on validation steps.
- Expected non-zero statuses use `cmd || rc=$?`.
- Mark steps with `== title` lines and results with `::safe-result:: key=value` lines.
- When a script drives work that can be unfinished while the script itself succeeds (for example an evaluation
  waiting for the owner), print `::safe-outcome:: COMPLETE|INCOMPLETE|BLOCKED text`. The report then shows the
  script status and the outcome separately, and a `PASS` with an outcome other than `COMPLETE` is labelled
  "the script ran correctly; the outcome is … , not complete".
- `unset PYTHONDONTWRITEBYTECODE`, so owner runs and Claude Code runs see the same working directory.

## Disclosure check scopes

`tools/public_release_check.py` runs the checks below. Exit 0 requires every scope to run and pass.

- **SAFE's own scans** (identifiers, denylist terms, secret patterns, forbidden files, workflow rules) on:
  - the publishable file set: `git ls-files -co --exclude-standard`;
  - every blob in history and the commit metadata (`--history`);
  - built artifacts (`--artifacts DIR`).
- **Compiled constants.** Every publishable Python file is compiled (not executed). Each string constant is
  checked after CPython's constant folding, which catches split-literal tokens that appear only in `__pycache__`.
- **Gitleaks**, one scan per scope:
  - `tree`: the publishable set plus the compiled-constant view;
  - `workspace`: the whole working directory including git-ignored caches. A leak there is reported as
    "git-ignored, never published" and still fails the check;
  - `history`;
  - `artifacts`: the extracted artifact contents.
- **Reporting.** Each leak is reported as rule, file, line and a SHA-256 prefix of the matched value. The
  value itself is never printed. `--json-report FILE` writes the redacted machine-readable result.
