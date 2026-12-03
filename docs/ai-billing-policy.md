# AI billing and budget policy (M4)

Status: implemented and tested with synthetic providers only. SAFE made **no** live model request
and initiated **no** paid inference while building or validating M4. Design: [ADR-0023](adr/0023-ai-billing-budgets-and-ledger.md).

## 1. Defaults

| Setting | Default | Meaning |
|---|---|---|
| `ai.enabled_providers` | `[fake, manual]` | The offline fake provider and the owner-operated manual workflow. Neither lets SAFE initiate inference |
| `ai.billing.<provider>.inference_authorized` | not set (false) | SAFE may not start inference with `claude_code` or `anthropic_api` |
| `ai.budget.metered_authorization_usd` | **0** | Additional metered spending authorized for SAFE-initiated inference |
| `ai.budget.per_assessment_usd`, `ai.budget.monthly_usd` | 0, 0 | SAFE-side budgets |
| `ai.budget.max_requests_per_session` | 60 | |
| `ai.budget.max_input_tokens_per_request` / `max_output_tokens_per_request` | 120 000 / 16 000 | |
| `ai.budget.max_retries` | 2 | Bounded; each retry is re-authorized and charged |
| `ai.allow_model_substitution`, `ai.allow_paid_fallback` | `false` (schema invariant) | Cannot be changed |

## 2. Model preferences (owner decision D3)

These are preferences, not dependencies. Every role is configurable (`ai.routes`) and can be
overridden per session (`--route ROLE=PROVIDER:MODEL:EFFORT`).

| Role | Used for | Default route |
|---|---|---|
| `standard_review` | Standard depth: architecture, threat model, review | `manual:claude-opus-5-5:high` |
| `deep_review` | Deep depth: source review | `manual:claude-fable-5-2:high` |
| `complex_reasoning` | Deep depth: architecture and threat model (later: dynamic reasoning) | `manual:claude-fable-5-2:xhigh` |
| `challenge` | Independent challenge review | `manual:claude-opus-5-5:high` (a different model improves independence; SAFE reports when it is the same) |

## 3. Billing classes

| Class | Provider | Metered? | Notes |
|---|---|---|---|
| `none` | fake | no | No charges possible |
| `user_operated` | manual | not by SAFE | The owner runs the requests in their own Claude Code session, under their own plan. SAFE records its estimates only |
| `subscription` | claude_code (configured) | **treated as metered** | SAFE cannot see plan limits or whether extra usage is enabled. Fable on a subscription may draw usage credits without prompting in `-p` mode |
| `usage_credits` | claude_code (configured) | yes | |
| `api_metered` | anthropic_api | yes | |
| `unknown` | anything unconfigured | refused | Fail closed (BILL-07) |

## 4. Authorizing paid use (owner action, not done in M4)

Paid use stays off until the owner edits `config.yaml`. An example that keeps a hard SAFE-side
ceiling of USD 5:

```yaml
ai:
  enabled_providers: [fake, manual, anthropic_api]
  billing:
    anthropic_api:
      billing_kind: api_metered
      inference_authorized: true
      paid_usage_authorized: true
      spend_limit_usd: "5"
      limit_enforcement: safe_ledger_estimate
      authorized_by: "<owner>"
      authorized_at: "<date>"
  budget:
    metered_authorization_usd: "5"
    per_assessment_usd: "2"
    monthly_usd: "5"
    authorized_by: "<owner>"
    authorized_at: "<date>"
```

The API provider also needs the official `anthropic` SDK. It is not a SAFE dependency in M4;
adding a pinned version is an owner decision.

## 5. What the numbers mean

| Ledger field | Source | Is it a bill? |
|---|---|---|
| `est_cost_usd` | SAFE, before sending: estimated input + **maximum** output at catalog list prices | No (upper bound) |
| `provider_reported_cost_usd` | Claude Code `total_cost_usd` (client-side estimate) or API token counts priced by SAFE | No |
| `charged_estimate_usd` | What SAFE counts against budgets: provider-based when a reply arrived, otherwise the upper bound | No |
| `verified_billed_usd` | Always empty in M4 (database constraint); SAFE has no billing-reconciliation source | — |

> All USD limits are SAFE ledger estimates checked before each request; none is enforced by the
> provider, and provider-side billing is not verified by SAFE.

`safe ai ledger [SESSION]` and `GET /api/v1/ai/ledger` show the ledger by billing class.

## 6. Failure behaviour

| Situation | Result |
|---|---|
| Provider not enabled, inference not authorized, budget too small, request limit, unavailable model, effective model ≠ requested | Session → `WAITING_FOR_APPROVAL`. The checkpoint is kept, and `safe ai resume` continues after the owner's decision. Nothing is sent |
| Request larger than the per-request limit | That unit FAILED (coverage gap recorded); the session continues |
| Transient error or timeout | Bounded retry (each retry re-authorized and charged) |
| Refusal | Unit REFUSED; coverage incomplete; no retry, no other model |
| Executor crash during a request | On reconcile the request becomes `unknown_outcome` and stays charged at its upper bound |
