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
```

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
