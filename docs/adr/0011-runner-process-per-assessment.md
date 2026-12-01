# ADR-0011: One supervised runner process per assessment

- **Status:** Accepted (M0)
- **Date:** 2026-12-01

## Context

Assessments must survive browser closes and API restarts, and stop must affect only assessment-owned processes.

## Decision

The API service spawns a `safe-runner` per assessment in a new session/process group. Workers get their own process groups recorded with PID + start time. The service reconciles runner liveness; the CLI can run the runner in the foreground for headless use.

## Consequences

Restarting the service never interrupts assessments; crash of a runner affects only its assessment.
