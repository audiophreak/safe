# ADR-0023: Pre-request authorization, SAFE-side budgets and a three-amount usage ledger

- **Status:** Accepted for M4
- **Date:** 2026-12-02
- **Implements:** ADR-0016 (BILL-01…08) for real providers

## Context

Owner decision D3 sets the model preferences:

- Opus 5.5 High for standard review;
- Fable 5.2 High for deep review;
- Fable 5.2 High or Extra High for complex reasoning;
- a separately configurable challenge model.

These are preferences, not dependencies. The default *additional metered spending authorization*
is **USD 0**. Claude Code on a subscription can draw usage credits without prompting in `-p` mode
(documented for Fable). SAFE cannot see plan limits, whether extra usage is enabled, or the actual
bill.

## Decision

1. **Every request is authorized before it is sent, from configuration and the ledger only.**
   - The provider must be enabled.
   - SAFE-initiated providers (`claude_code`, `anthropic_api`) need `inference_authorized` with
     `authorized_by`/`authorized_at`; nothing is authorized by default.
   - Billing attribution must be known.
   - The effort must be supported, and the context must fit the per-request limit and the model's
     context window.
   - The session must be under its request limit.
2. **Metered classes** are `api_metered`, `usage_credits` and **`subscription`**. Subscription
   counts as metered because SAFE cannot exclude a draw on usage credits. For these classes:
   - The *upper-bound* estimate (estimated input + maximum output, at catalog list prices) must fit
     the minimum of four remaining amounts: the additional metered authorization, the per-assessment
     budget, the monthly (UTC) budget and the provider spend limit.
   - All of these default to 0, so no metered request is possible until the owner records amounts
     with who/when.
3. **Ledger (`ai_requests`).**
   - A request is written as `sent` *before* the provider is called, with its upper-bound estimate
     as the charge.
   - On reply it is updated:
     - provider-reported tokens and cost, with the basis stated (Claude Code: client-side estimate;
       API: tokens priced by SAFE);
     - the effective model;
     - the outcome.
   - The charged estimate becomes the larger of the cost computed from reported tokens and the
     reported cost.
   - Requests whose reply was never recorded (executor crash) become `unknown_outcome` and keep the
     upper-bound charge.
   - `verified_billed_usd` is constrained to NULL in M4: SAFE has no billing-reconciliation source.
4. **Failure handling.**
   - A denial that needs an owner decision puts the session in `WAITING_FOR_APPROVAL`, with the
     checkpoint kept and resumable. Examples: authorization, budget, unavailable model, model
     mismatch.
   - A denial the owner cannot fix by authorization fails only that unit and records the coverage
     gap. Example: a request too large for its limit.
   - Retries are bounded (`max_retries`). Each retry is re-authorized and charged.
   - Refusals, policy denials and model mismatches are never retried on another model.
5. **Honesty in output.** Every status, ledger and report carries this statement:

   > All USD limits are SAFE ledger estimates checked before each request; none is enforced by the
   > provider, and provider-side billing is not verified by SAFE.

   Claude Code's `--max-budget-usd` is also a client-side estimate, so SAFE does not present it as a
   cap.

## Consequences

- With the defaults, only `fake` (no charges) and `manual` (owner-operated, outside SAFE's
  spending) work. This is intended for M4.
- Upper-bound charging overestimates spend. The owner sees both the estimate and the
  provider-reported figures, and neither is a bill.
- Prices in the catalog must be re-checked before any authorization is recorded. The catalog
  records its source and review date.
