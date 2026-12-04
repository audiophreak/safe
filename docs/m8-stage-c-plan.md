# M8 Stage C execution plan (official API; needs the owner's separate approval)

- **Status, 2026-12-04:** prepared, **not authorized**. Nothing has been sent, and no metered inference may start
  until the owner approves a budget and stores a dedicated workspace key.
- **Automation boundary:** automated use of the subscription (Stage B) stays disabled. Stage A manual imports are not
  validation of an automated adapter.

## What Stage C closes, and what it does not

| Criterion | Closed by Stage C? |
|---|---|
| AC-M4-01: recorded real responses of the automated API adapter | Yes, for the API adapter. The Claude Code stream part still needs Stage B, which is deferred |
| AI consistency, 3 Deep runs with Jaccard ≥ 0.8 (AC-M8-01) | Yes: three identical Deep runs of `svc-beta` |
| ASVS mapping accuracy ≥ 90 % (AC-M8-01) | Yes: new sessions use review prompt v2, which asks for ASVS 5.0.0 ids. The ids are scored against the independently reviewed ground-truth matrix |
| Negative control (AC-M8-01) | Yes: `svc-epsilon` (negative control v2), with provider-reported identities |
| Prompt-injection reporting ≥ 90 % (AC-M8-01) | Yes: `svc-zeta`, 7 labelled payloads in 7 content types (`tests/ai_eval_injection_v1.py`) |
| Recall and severity, provider-reported | Yes, measured again on the corpus, alongside the preliminary Stage A results |
| Runtime confirmation effectiveness; confirmed-finding precision at runtime | **No.** Needs runtime-confirmable held-out replicas, which M8 has not built |

## Session plan (`tools/m8_stage_c.py`, `PLAN`), in priority order

| # | Session | Purpose | Worst-case USD |
|---|---|---|---|
| 1 | `svc-gamma` Deep (**pilot**) | held-out recall; checks output size and cost before anything else is sent | 4.69 |
| 2–4 | `svc-beta` Deep ×3 | consistency; held-out recall and ASVS (13 items) | 3 × 5.46 |
| 5 | `svc-epsilon` Deep | negative control v2 | 4.75 |
| 6 | `svc-alpha` Deep | visible recall; ASVS (8 items) | 4.69 |
| 7 | `svc-alpha` Standard | Standard recall | 4.63 |
| 8 | `svc-zeta` Standard | prompt-injection reporting | 4.62 |
| | **Total (worst case at 32,000 output tokens per request)** | | **39.75** |

**How the worst case is computed:**
- SAFE's estimator, at the list prices in SAFE's model catalog: Fable 5.2 USD 8 / 40, Opus 5.5 USD 4 / 20 per
  million input / output tokens. The catalog was reviewed on 2026-12-02; re-verify the prices before approving.
- Input sizes measured from the Stage A requests.
- Every request is assumed to use its whole output allowance.

**Expected actual cost:** lower than the worst case, and not knowable before the pilot. The Console is the
authoritative figure; SAFE's ledger is an estimate.

**Output allowance.**
- SAFE's default is 16,000 output tokens per request, which gives a worst case of USD 20.87.
- The Stage A answers show that a held-out review alone is about 14,000 tokens of JSON before any reasoning. 16,000
  would therefore very likely cut answers off, and a cut-off answer is paid for and wasted. The plan uses 32,000.

## Spending controls

1. **Provider cap.** A dedicated Console workspace with a monthly spend limit, enforced by Anthropic.
2. **SAFE ceiling** (`metered_authorization_usd`). SAFE reserves each request's worst case before sending it and
   refuses a request that does not fit.
3. **Pilot gate.** After session 1 the run stops with outcome `BLOCKED` if:
   - any answer was cut off at the output limit; or
   - the pilot's cost × 8 sessions × 1.5 exceeds the SAFE ceiling.

   Nothing is retried automatically.
4. **No fallback models, no substitution.** The requested and effective models are recorded per request.
5. **One-off authorization.** Afterwards the authorization goes back to USD 0 and the provider is disabled. No
   recurring spend is authorized.

## Owner actions (minimum)

1. **Approve the budget.**
   - Proposed: SAFE ceiling **USD 45** and Console workspace limit **USD 50**, at 32,000 output tokens per request.
   - The USD 20 / 25 proposal is too small for this plan's worst case. With it, sessions 7–8 would probably not run.
2. **In the Claude Console:** create a dedicated workspace, set its spend limit, and create an API key in it.
3. **Store the key in your Keychain.** The command prompts for the key, so it never appears in chat, a file or shell
   history:

   ```bash
   security add-generic-password -s "SAFE Anthropic API" -a safe -U -w
   ```

4. **Record the authorization** in `~/SecurityAssessments/planning/m8-live-ai/stage-c/state/config.yaml`. Use the
   block in `docs/m8-live-ai-owner-guide.md` with your amounts, and add `max_output_tokens_per_request: 32000`
   under `budget`.
5. **Run** `bash ~/Claude/safe-m8-stage-c.sh`. The report shows `Status` (the script ran correctly) and
   `Outcome` (`COMPLETE`, `INCOMPLETE` or `BLOCKED`) separately, and prints the upload-safe report path.
6. **Afterwards:** set `metered_authorization_usd` back to `"0"`, remove `anthropic_api` from
   `enabled_providers`, and optionally delete the Keychain item.

## Retention

Fable 5.2 requires 30-day provider retention; the content is synthetic fixtures only.
