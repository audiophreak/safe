# ADR-0008: Pydantic models as the schema source of truth

- **Status:** Accepted (M0)
- **Date:** 2026-12-01

## Context

Findings, manifests, events, CLI JSON output and model outputs need machine-readable, versioned schemas.

## Decision

Define all interchange types in Pydantic v2; generate JSON Schema 2020-12 into `schemas/` at build; CI fails if generated schemas differ from committed ones; schema versions follow SemVer independently (`schema_version` field).

## Consequences

TypeScript types for the console are generated from the same schemas, preventing drift between CLI, API and UI.
