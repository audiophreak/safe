# ADR-0012: Engine-mediated action loop for AI-directed dynamic testing

- **Status:** Accepted (M0)
- **Date:** 2026-12-01

## Context

AI must direct dynamic testing adaptively, but the engine must enforce scope independently of the model, and the design must be provider-neutral.

## Decision

The model receives no tools that touch targets. Each turn it returns a schema-validated action proposal; the policy enforcement point checks it against the authorization manifest, budgets and rate limits; an adapter executes it; the redacted observation is returned as untrusted data. An MCP bridge exposing the same validated actions MAY be added later as an optimization, never as a bypass.

## Consequences

Works with any model that can produce structured output; makes every action auditable; costs some latency per step.
