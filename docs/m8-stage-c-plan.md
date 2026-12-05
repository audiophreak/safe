# M8 Stage C execution manifest (official API): included Max-plan API credits only, **executed 2026-12-05**

- **Status, 2026-12-05 (owner):**
  - The Console organization is linked to the Max plan, and its included monthly API credits are claimed.
  - Additional expenditure stays **USD 0**. Stage C uses the included credits only (ADR-0044).
  - **Executed:** authorized at 16:23:41Z; first pilot rejected before inference (ADR-0045); 23/23 inference
    requests succeeded after the fix. Results: docs/m8-evaluation-report.md §3.16.
- **Manifest:** `tools/m8_stage_c.py` (`PLAN`, `LIMITS`, `manifest()`), version `m8-stage-c-manifest-v2`.
  - Its sha256 is printed by `--manifest` and bound into the authorization.
  - Any change to sessions, routes, prompts, frozen inputs or limits changes the hash, and an authorization for the
    old hash sends nothing.
- **Round 3 of Stage A (requests 025–034) is suspended and preserved.** These sessions replace it:
  - no manual answers are needed;
  - nothing was deleted.
- **Unchanged:**
  - Stage B (automated subscription login) stays disabled;
  - Stage A imports are never presented as validation of the automated adapter.

## What needs live API inference (redundant inference eliminated)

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

**Ceiling (2026-12-05, included credits; supersedes every earlier proposal):**
- SAFE ceiling USD 40 (≥ the USD 37.06 worst case), Console workspace limit USD 45, and
  `max_output_tokens_per_request: 32000`.
- The provider-side stop is the exhaustion of the included credits, valid only while the purchased balance is 0,
  auto-reload is off and the organization is not invoiced.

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

**First live pilot, 2026-12-05 (commit 8d25e5a): rejected before inference.**
- **What happened:** the provider refused both pilot requests with HTTP 400 `invalid_request_error`, because the
  structured-output schema contained `maxItems` and `minimum`/`maximum`. The gate stopped everything else.
- **Fix (ADR-0045):** SAFE now sends an audited wire schema derived by the SDK's `transform_schema` and still
  validates every answer against the canonical schema. The fix does not change the manifest sha256.
- **Recovery:** `--recover-pilot` (`bash ~/Claude/safe-m8-stage-c.sh --recover-pilot`) replaces the pilot once,
  under the same authorization and only when every recovery condition holds. The failed session stays in the record
  and is scored as PENDING.
- **Charges:** the rejected requests stay charged at their reservation, USD 2.61, against the USD 40 ceiling. The
  remaining USD 37.39 covers the manifest's worst case of USD 37.06.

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

## Owner checkpoint (one): `bash ~/Claude/safe-m8-api-setup.sh`

**Before running it, in the Claude Console (browser, signed in to the organization linked to the Max plan):**
1. **Settings > Billing:** read "Promotional credits" (balance and expiry).
   - Confirm the purchased credit balance is **USD 0**.
   - Turn **auto-reload off**. It buys credits even while included credits remain.
   - Confirm the organization is not invoiced.
2. **Workspaces:** create a dedicated workspace (for example "SAFE eval") with a spend limit of **USD 45** (a
   backstop of unverified timing).
3. **API keys:** create a key **in that workspace**. Copy it only when the script asks.

**The script then records everything in one sitting.** Every result is captured by the runlog (upload-safe report
path printed at the end).
1. It asks you to type what the Console shows. It refuses to continue if a purchased balance, auto-reload or invoicing
   could fund further requests.
2. It stores the key in your login Keychain (`security add-generic-password ... -w`, hidden prompt). The key never
   appears in chat, on a command line, in a file or in a log.
3. It shows the manifest, its sha256 and the proposed ceiling. You type `AUTHORIZE <ceiling> <hash prefix>`.
4. It runs the offline preflight, which sends nothing.
5. It asks whether to start the automated evaluation now:
   - the run checks the Models API (no inference), then the pilot, then the bounded manifest, with no further owner
     checkpoint;
   - it stops by itself with `BLOCKED` if the pilot fails a check or the ceiling would be exceeded.

**Proposed ceiling:**
- SAFE ceiling **USD 40** of included credits, which covers the worst case of USD 37.06 (40 requests, every output
  allowance used up);
- workspace spend limit **USD 45**;
- expected about USD 13.64 (23 requests).

**Afterwards:** revoke with `uv run python tools/m8_credit_setup.py --home ~/SecurityAssessments/planning/m8-live-ai/stage-c revoke`.
Optionally, delete the Keychain item and the workspace key.

## Retention

Fable 5.2 requires 30-day provider retention; the content is synthetic fixtures only.
