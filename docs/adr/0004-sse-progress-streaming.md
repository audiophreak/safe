# ADR-0004: Server-Sent Events for progress

- **Status:** Accepted (M0)
- **Date:** 2026-12-01

## Context

Live monitoring needs push updates that survive reconnects. WebSockets add an upgrade path that must also be protected against cross-site use.

## Decision

Use SSE (`text/event-stream`) backed by the persistent event log; `id:` = event `seq`; clients resume with `Last-Event-ID`. WebSocket upgrades are rejected.

## Consequences

- Same-origin cookie auth + Origin check covers SSE; no extra protocol surface.
- Replay from the event log makes browser closes/reconnects lossless (HOST-09).
- One-way only; commands use normal CSRF-protected POSTs.
