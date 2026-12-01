# ADR-0007: No pause control in v1; stop and resume from checkpoint

- **Status:** Accepted (M0)
- **Date:** 2026-12-01

## Context

Suspending (`SIGSTOP`) scanners or a model session does not reliably preserve external state (network sessions time out, provider streams break, containers keep running).

## Decision

Do not offer Pause. Offer graceful Stop and Resume from checkpoint, which re-runs at most the in-flight work unit. Revisit per-phase pause where an adapter can prove resumability.

## Consequences

The console never represents cancellation or suspension as a resumable pause (brief §6).
