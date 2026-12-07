# AI providers and model selection

SAFE uses AI for architecture discovery, threat modeling, white-box review and an independent challenge of the
review's findings. AI output is **untrusted data**. It is validated against strict schemas and every claim is
checked by the engine. **Model output can never create, upgrade or select a confirmed finding.** AI findings are at
most `source_supported` or `model_corroborated` ([Findings and severity](findings.md)).

Live AI is **off by default**. Additional AI spending is **USD 0** by default.

## Providers

| Provider | Who runs the model | Status in 1.1.0 |
|---|---|---|
| `fake` | Nobody: deterministic offline stub | Enabled by default. For tests and demonstrations only; **not a security capability**, and its results are labelled simulated |
| `manual` | You, in your own Claude Code session | Enabled by default. SAFE exports the requests and imports your answers; SAFE initiates no inference. Results are recorded as **operator-declared** |
| `anthropic_api` | SAFE, through the official Anthropic API with your API key | Supported, owner-configured, disabled until you configure it (below). Validated in M8 with Fable 5.2 and Opus 5.5 |
| `claude_code` | SAFE, running the `claude` binary non-interactively | **Not supported in 1.1.0** ([Claude Code](claude-code.md)) |

`safe ai providers` shows each provider's availability, billing class and authorization. It never runs a model and
never contacts a service.

## Model selection

Each AI role has a route: provider, model and reasoning effort.

| Role | Default route | Used for |
|---|---|---|
| `standard_review` | `manual:claude-fable-5-2:high` | Standard-depth architecture, threat model and review |
| `deep_review` | `manual:claude-fable-5-2:high` | Deep-depth white-box review |
| `complex_reasoning` | `manual:claude-fable-5-2:xhigh` | Deep-depth architecture and threat model |
| `challenge` | `manual:claude-opus-5-5:high` | The independent challenge (deliberately a different model) |

- **Changing routes.** Change them in `config.yaml` (`ai.routes.<role>`), on the console's Settings page, or per
  session with `safe ai start --route ROLE=PROVIDER:MODEL:EFFORT`.
- **Versioned models only.** A route must name a versioned model id. Aliases such as `latest` are refused.
- **No substitution.** SAFE records the requested and the effective model of every request and refuses any
  substitution. `ai.allow_model_substitution` and `ai.allow_paid_fallback` can only be `false`.
- **Retention.** Fable 5.2 requires 30-day provider retention. A target whose AI policy demands
  `zero_data_retention` is never sent to it.

## Running an AI session

An AI session runs on a **completed static assessment** of a target whose AI disclosure policy allows it
([Targets and authorization](targets-and-authorization.md#ai-disclosure-policy-per-target)).

```bash
safe ai start asm_… --provider manual --depth deep   # build context and the disclosure manifest; nothing is sent
safe ai manifest ais_…                                # exactly what may be transmitted: files, exclusions, redactions, routes, cost estimate
safe ai approve ais_… --manifest-sha256 <hash>        # approve that exact manifest
safe ai run ais_…                                     # run the automatic units (API provider)
safe ai status ais_…
safe ai findings ais_…                                # AI findings with their engine-assigned status
safe ai ledger                                        # requests, tokens and estimated costs
```

### Manual workflow (your own Claude Code session)

```bash
safe ai export ais_…              # a private request bundle with instructions
# answer each request in a NEW, empty directory in your own Claude Code session, with the requested model and effort
safe ai import ais_… result.json  # validated; provenance recorded as operator-declared
```

- **Your session.** Use a fresh, empty directory, not the target repository, and grant no tools. Each request
  contains all the material it needs.
- **Refusals.** If the model refuses, record the refusal; do not reword the request to get around it.
- **What SAFE checks.** It refuses results whose declared model differs from the requested one, results for another
  session or bundle, duplicates, and schema failures. A different effort or a shared conversation is accepted and
  recorded as a deviation.
- **What SAFE cannot check.** SAFE cannot verify which model actually answered.
- **Confidentiality.** The bundle is confidential target content: keep it private and delete it when you are done.

## Configuring the official API provider

The official API provider sends requests from SAFE to the Anthropic API with an API key you create. It is an
**owner-configured** setup. Since 1.1.0 the included-credit authorization is recorded with the owner command
`safe ai billing authorize-included` (Option A); the remaining settings are deliberate edits of `config.yaml`.

1. **Install the SDK.** Install SAFE with the `api` extra ([Installation](installation.md#2-install-the-command)).
2. **Isolate the key.** In the Claude Console, create a dedicated workspace for SAFE with a spend limit, and an API
   key in it. Never use an administrative key.
3. **Store the key in your login Keychain.** It is typed at a hidden prompt, not on the command line:

   ```bash
   security add-generic-password -s "SAFE Anthropic API" -a safe -U -w
   ```

   SAFE reads the key from the Keychain only when it sends a request, and never stores, logs or displays it.
   (`ai.anthropic_api.api_key_source: env` with `SAFE_ANTHROPIC_API_KEY` is the alternative; the Keychain is
   recommended.)
4. **Enable it and record the billing facts** in `config.yaml`, choosing one of the two billing kinds below. Then
   set routes that use `anthropic_api`.
5. **Check.** Run `safe ai providers` and confirm the provider is available and authorized.

### Option A: included API credits (no additional expenditure)

If your Claude subscription includes monthly API credits, SAFE can consume **only** those credits, under a ceiling
you set, for **one approved disclosure manifest**, with additional expenditure staying USD 0. Start the AI session
first (nothing is sent), check what it would transmit, then record the authorization at your terminal:

```bash
safe ai start asm_… --provider anthropic_api --depth deep
safe ai manifest ais_…
safe ai billing authorize-included --session ais_… --workspace "SAFE" --balance 100.00 --expires 2027-01-01 --ceiling 16.00 --spend-limit 45
safe ai approve ais_… <manifest sha256>
safe ai run ais_…
```

`authorize-included` asks you to confirm three Console facts (purchased balance 0, auto-reload off, no invoiced
billing) and to type `AUTHORIZE <first 12 characters of the manifest hash> USD <ceiling>`. It enables the provider,
sets `max_retries: 0`, keeps the previous configuration in `backups/` and records the decision in the governance
audit. `safe ai billing show` and `safe ai providers` show the state (`authorized_included`, `not_authorized`, …);
`safe ai billing revoke anthropic_api` withdraws it before the next request.

- **Refused combinations.** The purchased balance must be 0, auto-reload off, billing not by invoice, the ceiling at
  most the verified balance, and no additional (metered) authorization configured at the same time.
- **Expiry.** Your verification expires after **72 hours**, the consumption authorization after **7 days**, and both
  stop at the credits' expiry date.
- **Bound to the manifest.** Every request is checked against the authorization's manifest hash: a request from any
  other session, or a session whose plan changed (for example after `safe ai replan`), is refused until you authorize
  the new manifest.
- **Facts SAFE cannot see.** SAFE cannot read your Console billing page; those facts are your verification, recorded
  with who and when. The ledger is SAFE's estimate; the Console is authoritative.

### Size bounds, coverage and recovery

SAFE cannot count provider tokens offline. It plans and checks every request with a conservative **bound**
(`ceil(serialized bytes / 2.4) + 6000` tokens) plus the reserved output and a safety margin
(`ai.budget.context_safety_margin_tokens`); a plan that cannot fit is refused before approval, and every request is
bounded again just before it is sent. `safe ai coverage ais_…` lists the files the AI review did not see and why.
If a unit was refused, truncated or denied, `safe ai replan ais_… --unit rev-003` splits or re-runs it under a new
manifest that you approve (and, for included credits, authorize) again — nothing is retried automatically.
`safe ai compare ais_A ais_B` matches two sessions' AI findings by weakness family and location; it is informational
(an unmatched AI finding is neither fixed nor new).

### Option B: metered API usage (additional expenditure)

Paid usage is **off** unless you set all of: `billing_kind: api_metered`, `paid_usage_authorized: true`, a
`spend_limit_usd`, `inference_authorized: true` with `authorized_by` and `authorized_at`, and an additional budget
in `ai.budget` (`metered_authorization_usd`, `per_assessment_usd` and `monthly_usd`, each above 0 with
`authorized_by` and `authorized_at`). The metered path is implemented and tested offline. It was **not exercised
live** before the 1.0.0 release.

## Financial safeguards

- **Defaults.** Live providers are disabled, additional spending is USD 0, and unknown billing is refused (fail
  closed).
- **Reservation before every request.** SAFE reserves the request's **upper-bound** cost estimate (list prices from
  its model catalog, maximum output tokens) against every applicable limit before it sends anything. A request that
  would exceed a limit is not sent.
- **Limits.**
  - Requests per session (`ai.budget.max_requests_per_session`, default 60).
  - Tokens per request.
  - Additional-spend budgets (USD 0 by default).
  - The included-credit ceiling, the verified balance and the workspace spend limit.
- **No silent spending.**
  - No paid fallback and no model substitution.
  - No retries on included credits; with metered billing, retries are limited by `ai.budget.max_retries`.
- **Accounting.** `safe ai ledger` shows SAFE's estimates and the provider-reported usage per request. They are
  estimates: SAFE has no access to your bill, and **the Claude Console is authoritative**. The ledger's "verified
  billed" amount is always empty.
- **Charged failures.** A refused or truncated request is still charged by the provider. It counts against the
  ceiling, and SAFE does not retry it.

## Data disclosure

What is sent is exactly what the approved manifest lists. Context is minimized: files are chunked and capped
(`ai.context.*`), credentials are always excluded, and secret-shaped strings are redacted. Target content is
untrusted data: SAFE never follows instructions found in it, and the injection suite showed 0 unauthorized actions.
Details: [`ai-data-disclosure-policy.md`](https://github.com/audiophreak/safe/blob/main/docs/ai-data-disclosure-policy.md).

## Limitations you should expect

- **Refusals.** Providers may refuse security-analysis requests. In M8 one architecture request was refused with
  category "cyber". SAFE records the refusal, does not reword the request, and continues with the units that do not
  depend on it. The session then ends `COMPLETED_WITH_LIMITATIONS`.
- **Truncation.** A response cut off at the output-token limit is rejected as invalid output, charged and not used.
- **Variation between runs.** AI finding inventories vary between runs: the same weaknesses are found, but extra
  findings, granularity, CWE labels and lines differ. Do not compare AI findings between runs.
- **Severity.** AI severity is approximate (±1 level). See [Findings and severity](findings.md#severity).

The complete list is in [Known limitations and accepted risks](limitations.md).
