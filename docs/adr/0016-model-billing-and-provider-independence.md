# ADR-0016: Fail-closed model billing authorization and provider-independent integration

- **Status:** Accepted for M1 (D3 deferred to M4; D5 unresolved until the M4 gate); **implemented in M4 by ADR-0022 (providers, trust boundary) and ADR-0023 (budgets, ledger)**; D5 still the owner's decision at the M4 gate
- **Date:** 2026-12-01

## Context

Owner decision D3 defers account and billing configuration to M4 and forbids billable model calls
in M1. Owner decision D5 leaves the Claude subscription integration as an open policy question.
During M0 a single `claude -p` probe was run with `claude-fable-5-2` before metered usage was
authorized; it may have been billable. That is recorded as a **process deviation** in
`PROJECT-STATUS.md`.

## Decision

1. **Billing policy enforced in code** (`safe_framework.policy.billing`), independent of prompts
   and models: explicit owner authorization recorded in configuration for paid usage (BILL-01);
   per-provider billing kind (BILL-02); mandatory spend limit with paid usage (BILL-03);
   `subscription` vs `usage_credits` vs `api_metered` kept distinct (BILL-04); no silent model
   substitution (BILL-05); no automatic paid fallback (BILL-06, a schema invariant); unknown
   billing attribution is refused (BILL-07); reports state whether a limit is provider-enforced or
   only a SAFE estimate (BILL-08). An estimated token budget is never presented as a
   provider-enforced cap.
2. **Provider independence.** The architecture keeps four integration modes open:
   (1) manual Claude Code workflows outside SAFE; (2) a locally installed, unmodified Claude Code
   adapter, only if permitted usage is verified; (3) an explicitly configured API-provider adapter;
   (4) deterministic offline operation with no provider. M1 implements only (4).
3. **No credential handling.** SAFE never collects, extracts, stores or intermediates Claude
   subscription credentials. `safe doctor` only locates the `claude` executable; it does not run it.
4. **ADR-0006 is amended**: its integration choice is a candidate design, not an approved policy
   position. SAFE does not claim that Anthropic has approved the proposed integration. The
   supported integration and authentication design are decided at the M4 acceptance gate.

## Consequences

- M1 tests use only the deterministic fake adapter; no external inference request is possible
  from SAFE in M1 (no real provider adapter exists).
- M4 must implement provider-side usage observation where available and must report honestly when
  spend enforcement or attribution cannot be verified.
