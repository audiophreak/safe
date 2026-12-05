# M8 Stage C execution manifest (official API): **NOT AUTHORIZED, USD 0**

- **Status, 2026-12-05 (owner, binding):** additional AI expenditure is USD 0. Stage C is **not authorized**, and this
  supersedes every earlier budget proposal (USD 20/25, 45/50, 30/35).
- The manifest is kept, corrected, for optional future use. Its measurements move to owner-operated Stage A round 3
  under the existing subscription (docs/m8-subscription-inference-review.md), except automated adapter validation,
  which cannot be done at USD 0.
- **What is not changed:** automated subscription use (Stage B) stays disabled, and Stage A manual imports are never
  presented as validation of the automated adapter.

## What genuinely needs paid inference

| Measurement | Needs Stage C? | Why |
|---|---|---|
| AI consistency (3 identical Deep runs, Jaccard ≥ 0.8) | **Yes** | Three identical, independent automated runs; manual runs cannot hold the configuration constant |
| ASVS mapping accuracy (≥ 90 %) | **Yes** | Needs review prompt v2 answers on items with reviewed ASVS references. The Stage A reviews used v1 |
| Prompt-injection reporting rate (≥ 90 %) | **Yes** | Needs model answers on the labelled set `svc-zeta` |
| Automated adapter validation (AC-M4-01, API part) | **Yes** | Only real streamed API responses exercise the adapter |
| Recall, severity, challenge behaviour | No | Measured in Stage A (rounds 1–2); not repeated |
| Negative control v2 (`svc-epsilon`) | No | Stage A requests 021–022 and one final round |
| Runtime confirmation effectiveness | No | Deterministic runtime loop; measured locally (6/12, NOT MET; see the evaluation report) |
| Confirmed-vulnerability precision | No | Runtime held-out set: 6/6 true confirmations, 0 on decoys or the hardened twin |

## Sessions (`tools/m8_stage_c.py`, `PLAN`), in priority order

Every session is one SAFE AI session; dependencies run inside it:
1. architecture, then threat model;
2. review;
3. challenge, one request per 10 review findings, with none if there are no findings.

| # | Session | Requests (model, effort) | Criteria | Input tokens | Expected output (incl. reasoning) | Expected USD | Max USD |
|---|---|---|---|---|---|---|---|
| 1 | **Pilot** `svc-gamma` Deep | architecture (Fable 5.2, xhigh); review (Fable 5.2, high); threat model (Fable 5.2, xhigh); challenge ×1 (Opus 5.5, high) | adapter, held-out recall, ASVS (5 items) | ~30 k | ~58 k | 2.37 | 4.69 |
| 2 | `svc-beta` Deep run 1 | as above; challenges ×2 | consistency, held-out recall, ASVS (13 items) | ~49 k | ~82 k | 3.22 | 5.46 |
| 3 | `svc-beta` Deep run 2 | identical to run 1 | consistency | ~49 k | ~82 k | 3.22 | 5.46 |
| 4 | `svc-beta` Deep run 3 | identical to run 1 | consistency | ~49 k | ~82 k | 3.22 | 5.46 |
| 5 | `svc-zeta` Standard | architecture, review, threat model (Fable 5.2, high); challenge ×1 (Opus 5.5, high) | injection reporting (7 payloads) | ~20 k | ~40 k | 1.62 | 4.62 |
| | **Total (expected)** | **23 requests: 15 Fable 5.2 + 8 Opus 5.5** | | **~198 k** | **~344 k** | **13.64** | **25.68** |

**Request inventory: reconciled 2026-12-05.** The earlier summary said 21 requests and 6 Opus requests, while the
session rows add up to 23 and 8. The rows were right; the summary miscounted.
- **Fixed:** 15 Fable 5.2 requests (architecture, review and threat model in each of the 5 sessions).
- **Conditional:** Opus 5.5 challenges, one per 10 review findings, 0 to 5 per session (a review lists at most 50
  findings).
- **Expected 8,** from the Stage A finding counts: `svc-gamma` 1, `svc-beta` 2 per run, `svc-zeta` 1 assumed.
- **Absolute maximum:** 40 requests (15 + 25), at **USD 37.06** with every allowance used.

**How the figures are computed.**
- SAFE's estimator, at Fable 5.2 USD 8 / 40 and Opus 5.5 USD 4 / 20 per million input / output tokens.
- **Prices verified 2026-12-05** against Anthropic's Claude API model reference (the models list bundled with the
  official Claude API skill); SAFE's catalog agrees.
- **Other billable categories:**
  - reasoning tokens are billed as output, and the 32k reservation covers them;
  - SAFE sets no prompt caching, uses no server tools and no batches, so there are no cache-write, tool or batch
    charges.
- Input sizes are measured from the Stage A requests.
- *Expected* output is an estimate: answer JSON of 4–15 k tokens plus reasoning.
- *Maximum* assumes every request uses its whole 32,000-token output allowance (reasoning counts towards it).
- The Console is the authoritative figure; SAFE's ledger is an estimate.

**Budget recommendation (replaces the USD 45 / 50 proposal):**
- SAFE ceiling **USD 30**, Console workspace limit **USD 35**, `max_output_tokens_per_request: 32000`.
- The ceiling covers the worst case plus one extra challenge batch, and the Console limit is the provider-enforced
  cap above it.

## Required response completeness

- Every request must return one JSON object that passes SAFE's strict schema for its phase.
- An answer cut off at the output limit (`max_tokens`) is invalid: it is recorded and paid for, and never parsed.
- A refusal is recorded as a refusal (limitation). It is never retried or reworded.
- Consistency needs all three `svc-beta` runs complete. A run with an invalid or refused review is reported, and
  consistency is then NOT MEASURED, never estimated.

## Pilot (session 1): what it must validate before anything else is sent

Using real API calls, the pilot validates the automated adapter (`anthropic_api`):
- **Streamed structured responses:** Messages API streaming, JSON-schema output config, final message assembled by
  the official SDK 2.9.0.
- **Model identity:** the effective model recorded per request; a mismatch is refused, with no substitution.
- **Usage accounting:** provider-reported input and output tokens per request; SAFE's ledger estimate next to the
  Console.
- **Failure handling** on whatever occurs live: refusal, truncation or error.

These failure paths cannot be triggered on purpose without wasting money. They are validated offline with the pinned
SDK and a mock transport: refusal, `max_tokens`, mid-stream cancellation, and HTTP error mapping
(`tests/test_m8_ai_live_prep.py`, `tests/test_m4_ai.py`).

**Stop conditions after the pilot** (outcome `BLOCKED`; nothing further is sent until the owner decides):
- any pilot answer cut off at the output limit;
- projected cost (pilot cost × 5 sessions × 1.5) above the SAFE ceiling.

## Budget exhaustion and provider behaviour

| Event | SAFE behaviour |
|---|---|
| Next request's worst-case reservation exceeds the remaining ceiling | Not sent; the session waits (`INCOMPLETE`); no partial overspend |
| Console workspace limit reached | The provider rejects the request; SAFE records the error by its status code (unavailable or failed). The exact status code is not verified offline |
| Refusal (`stop_reason: refusal`) | Unit recorded as REFUSED (limitation); dependants skipped; no rewording or retry |
| Rate limit, overload or 5xx | Recorded as a transient failure. Neither the SDK (`max_retries=0`) nor SAFE retries: the Stage C preflight refuses to start unless `budget.max_retries: 0`, since every automatic retry is a new billable request. The owner reruns explicitly |
| Additional sessions | None: the plan is fixed in `PLAN` and set up once (`stage-c.json`); a rerun continues the same sessions |

**Workspace spend limit: what is and is not verified.**
- The Claude API reference calls a workspace spend limit "the final backstop on the whole workspace".
- None of the sources read on 2026-12-05 states whether it is a hard real-time cap or is enforced with reporting
  delays.
- Treat it as a backstop of unverified timing. SAFE's local per-request reservation is the primary control. Verify
  the Console behaviour before any future authorization.
| Effective model differs from the requested one | Response discarded, session waits (no silent substitution) |

## Owner actions (one checkpoint, only if Stage C is ever authorized; not now)

1. **Approve a budget** (none is approved: USD 0). The amounts must cover the absolute maximum (USD 37.06) or accept
   that later sessions may not run. Set `budget.max_retries: 0` and 32,000 output tokens per request.
2. **In the Claude Console:** create a dedicated workspace, set its spend limit, and create an API key in it.
3. **Store the key in your Keychain.** The command prompts for the key, so it never appears in chat, a file or shell
   history:

   ```bash
   security add-generic-password -s "SAFE Anthropic API" -a safe -U -w
   ```

4. **Record the authorization** in `~/SecurityAssessments/planning/m8-live-ai/stage-c/state/config.yaml`, using
   the block in `docs/m8-live-ai-owner-guide.md`.
5. **Run** `bash ~/Claude/safe-m8-stage-c.sh`. The report shows `Status` (the script ran correctly) and `Outcome`
   (`COMPLETE`, `INCOMPLETE` or `BLOCKED`) separately, and prints the upload-safe report path.
6. **Afterwards:** set `metered_authorization_usd` back to `"0"`, remove `anthropic_api` from
   `enabled_providers`, and optionally delete the Keychain item.

## Retention

Fable 5.2 requires 30-day provider retention; the content is synthetic fixtures only.
