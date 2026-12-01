# ADR-0005: SQLite (WAL) as the single state store

- **Status:** Accepted (M0)
- **Date:** 2026-12-01

## Context

State must be durable, transactional and local, with no external database (ARC-05).

## Decision

One SQLite database in the private state directory, WAL mode, `synchronous=FULL` for state transitions, foreign keys on, schema migrations versioned in code. Large artifacts are files in the content-addressed evidence store, referenced by hash.

## Consequences

- Runner and service are separate processes writing the same DB; WAL supports one writer at a time — writes are short transactions with busy timeout; the runner is the main writer.
- Backups via the SQLite online backup API.
- Not suitable for multi-host deployment — a non-goal for v1.
