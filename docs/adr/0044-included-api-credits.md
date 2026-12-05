# ADR-0044: Consuming subscription-included API credits without additional expenditure

- **Status:** Accepted for M8 (owner decision of 2026-12-05); implemented; **executed 2026-12-05** (Stage C, 23 inference requests; see ADR-0045 for the rejected first pilot)
- **Relates to:** ADR-0016, ADR-0023, ADR-0038, ADR-0042; docs/m8-stage-c-plan.md

## Context

The owner linked a Claude Console organization to their Max plan and claimed its monthly API credits. Additional
expenditure stays **USD 0**.

Provider terms, reviewed 2026-12-05 (platform.claude.com "API credits for subscribers" and the support article on
monthly API credits):
- **Amount and cycle:** Max includes USD 100 of API credits per billing cycle. They expire at the end of the cycle,
  with no rollover.
- **Visibility:** they appear as "Promotional credits" on the Console Billing page. No API reports them without an
  administrative key.
- **What they cover:** the Messages API, including Message Batches. Claude Code is not covered (the support article
  covers `claude -p` with a linked-organization API key). Other platforms (Bedrock, Vertex, Foundry) are not covered.
- **Order of use:** included credits are consumed first, then purchased credits.
  - Auto-reload buys credits based on the purchased balance and fires even while included credits remain.
  - Invoiced organizations are billed for usage beyond the credits.
  - With no purchased credits, requests stop when the included credits run out ("credit balance too low").
- **Spend cap:** credit-funded usage counts towards the organization's monthly spend cap. A workspace spend limit
  is a backstop whose enforcement timing is not documented.

## Decision

1. **New billing class `included_credits`** (schema v8), kept apart from `api_metered`. Consuming included credits
   is a separate authorization from additional expenditure. With an included-credit record:
   - `paid_usage_authorized` is refused;
   - `ai.budget.metered_authorization_usd` must be 0.
2. **Owner-verified billing facts.** SAFE cannot read the Console. The owner records the facts in a typed,
   interactive step (`tools/m8_credit_setup.py verify`):
   - the included balance and its expiry;
   - purchased balance **0**;
   - auto-reload **off**;
   - **not** invoiced;
   - the dedicated workspace and its spend limit.

   The configuration refuses any other combination. Every request re-checks that the verification is at most 72 h old
   and that the credits have not expired.
3. **Bounded, non-recurring authorization.** The owner types `AUTHORIZE <ceiling> <manifest hash prefix>`. It is
   valid only for:
   - the manifest whose sha256 it names;
   - 7 days;
   - the ceiling (cumulative from the authorization, never renewed).

   No retries (`max_retries: 0`).
4. **Local reservation.** Before every request, SAFE reserves its upper-bound cost against all of:
   - the ceiling;
   - the verified balance;
   - the workspace limit.

   It reserves input estimate plus the full output allowance, where reasoning is billed as output. Each response is
   charged from the provider-reported usage breakdown:
   - cache writes at the 1-hour price, cache reads at the input price;
   - fast-mode and US-geography multipliers when present.

   SAFE requests none of these. Any appearance is flagged, and it stops the pilot.
5. **No API request before authorization.** After authorization, the first request is a Models API lookup
   (metadata, not inference). The pilot follows.
6. **Key handling unchanged (ADR-0038):**
   - a dedicated workspace key in the owner's login Keychain, typed at a hidden prompt;
   - SAFE stores only the item's name, reads the key at request time into memory, and never logs or prints it;
   - no inherited `ANTHROPIC_*` variable is used, and Claude Code's own authentication is untouched.

## Consequences

- The provider-side hard stop holds only while the owner-verified conditions hold. SAFE cannot observe them between
  verifications, hence the 72 h re-verification.
- SAFE's ledger is an estimate. The Console is authoritative.
- AC-M4-01 (live API adapter) becomes satisfiable at USD 0 additional, once the owner authorizes and the pilot passes.
