# ADR-0043: Runtime assessment methodology — declaration-assisted primary, autonomous reported separately

- **Status:** Accepted for M8 (owner decision of 2026-12-05)
- **Relates to:** ADR-0012, ADR-0019, ADR-0025, ADR-0040; docs/m8-evaluation-report.md §3.11

## Context

Runtime confirmation was measured on three frozen held-out sets:

| Set | Autonomous | Declaration-assisted | Notes |
|---|---|---|---|
| v1 | 6/12 | — | history |
| v2 | 9/14 | 1/14 | proposal-overflow defect, fixed afterwards; not re-measured |
| v3 | 10/18 | 15/18 | same author as the implementation |

Autonomous discovery cannot find routes that nothing links or documents, and cannot know which routes require
authentication. Real assessments are scoped by the application owner, who knows the routes, the authentication
requirements and the interface.

## Decision

1. **Declaration-assisted assessment is the primary comprehensive runtime validation mode.** The operator supplies
   legitimate assessment inputs:
   - the routes in scope (`endpoints`);
   - which routes require authentication by design (`protected_endpoints`);
   - interface facts: interface documents and URL-valued query parameters (`interface_documents`,
     `url_parameters`, new in M8);
   - the authorized scope (the authorization manifest).
   These inputs state requirements and interfaces, never which item is vulnerable. Evaluation sets list vulnerable
   and safe routes alike in every declaration.
2. **Autonomous discovery stays a distinct capability.** Its effectiveness is always reported separately.
   - It is **never** reported as meeting the original 80 % threshold unless it does.
   - It keeps the default authorization (one P5 rule, at most 4 validation actions).
3. **P5 authorization in declaration-assisted mode is sized to the declaration.**
   - The owner authorizes one canary validation per declared URL parameter and one test-identity validation per
     declared object route.
   - Each technique has its own bounded rule, and nothing is unbounded.
   - The sizing uses the operator's declaration only (every declared candidate, vulnerable or not), never an
     evaluation inventory.
   - Policy is unchanged: the engine still enforces every rule's technique, target, window and bound, and falls back
     to per-action owner approval when a bound is used up. Blocked validations are reported as blocked, never as
     misses.
4. **Acceptance for AC-M8-01 runtime effectiveness (≥ 80 %)** is measured in declaration-assisted mode, on a frozen
   set whose authoring is independent of the implementation (runtime v4). The degree of independence is stated with
   the result.
5. **History is preserved.** v1, v2 (including the overflow defect), v3 autonomous 10/18, v3 declaration-assisted 15/18
   and every recorded harness failure stay in the record unchanged.

## Consequences

- `RuntimeSpec.url_parameters` closes the "URL parameter without metadata" gap by letting the operator state an
  interface fact. It has the same standing as an OpenAPI `format: uri`.
- The authorization-limit gap is closed by explicit owner authorization sized to the declared scope. The engine's
  safeguards are not raised or bypassed.
- Comparisons across sets must name the mode and the authorization used.
