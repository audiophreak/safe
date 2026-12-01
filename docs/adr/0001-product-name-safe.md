# ADR-0001: Product name SAFE

- **Status:** Proposed (owner decision D1)
- **Date:** 2026-12-01

## Context

The M0 brief used the working name ASAF ("Application Security Assessment Framework") and CLI `asaf`. The owner's accompanying statement names the product **SAFE — Security Assessment Framework for Everyone**.

## Decision

Use **SAFE** as the product name, `safe` as the CLI command and Python distribution/import name (`safe`, final PyPI name to be checked before any publication), `SAFE` for runtime directories (`~/Library/Application Support/SAFE`). Keep the repository path `~/Developer/application-security-framework` and the intended GitHub name `audiophreak/application-security-framework` as given in the brief unless the owner renames it.

## Consequences

- `safe` was not found on PATH or as a Homebrew formula locally (checked 2026-12-01), but it is a generic word; a PyPI name collision is likely and must be checked at M9 (fallback distribution name e.g. `safe-assess`, keeping the `safe` command).
- All documentation uses SAFE; ASAF appears only as the historical working title.
