# Contributing to SAFE

Thank you for helping. SAFE is in its design stage (M0); contribution workflow below applies from
M1 onward.

## Ground rules

- Discuss substantial changes in an issue first. Architectural changes need an ADR in `docs/adr/`.
- Keep the core technology-agnostic: language/framework knowledge belongs in profiles and
  adapters, not in the engine.
- Every change that affects behaviour includes tests and documentation updates.
- Never commit real findings, evidence, credentials, private code, personal paths or machine
  identifiers. Use synthetic fixtures. `python3 tools/public_release_check.py` must pass.
- Never copy text of standards whose licence does not permit it. Standards catalogs are imported
  from their official sources by the standards engine (see `docs/standards-strategy.md`).
- Do not add a dependency without justification (security value, licence, maintenance, ARM64
  support). Pin exact versions.

## Development workflow (from M1)

```bash
uv sync --locked
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy src
npm --prefix web ci && npm --prefix web run check
python3 tools/public_release_check.py
```

## Pull requests from forks

CI for untrusted pull requests runs with read-only tokens, no secrets, and never executes
assessment of real targets or model calls. Maintainers review workflow changes with extra care.

## Adding an adapter or profile

- Scanner adapters implement the contract in `docs/scanner-strategy.md` §4 and must pass the
  adapter contract test suite (including the "scanner failure is not a clean result" tests).
- Model adapters implement the contract in `docs/ai-assessment-architecture.md` §4.
- Profiles declare their applicable standards requirements by catalog ID and version.

## Licence

By contributing you agree that your contributions are licensed under the project licence
(Apache License 2.0, proposed). Add a `Signed-off-by` line (Developer Certificate of Origin)
to each commit (`git commit -s`).
