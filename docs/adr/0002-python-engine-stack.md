# ADR-0002: Python engine with uv, Typer, FastAPI, Pydantic

- **Status:** Accepted (M0)
- **Date:** 2026-12-01

## Context

The engine orchestrates subprocess tools, parses many output formats, runs a local API and must run on macOS and Linux. The owner's Developer Platform already standardizes on Python + uv with exact pins and an `exclude-newer` buffer.

## Decision

Python ≥ 3.13 (3.14 verified locally), uv for environments/lockfile, Typer for the CLI, FastAPI + uvicorn (single worker) for the API, Pydantic v2 for all data models, pytest/Hypothesis for tests, ruff + mypy for quality.

## Consequences

- Matches existing conventions; ARM64-native; good subprocess and SQLite support.
- Typer and FastAPI share Pydantic models, keeping CLI and API contracts identical.
- Swift was considered for native macOS integration but would block Linux support; macOS-specific capabilities use small, separately signed helpers only where Python cannot reach an API (e.g. Accessibility), decided in M5.
