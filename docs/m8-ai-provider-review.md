# M8: AI provider review (D3/D5) and bounded live-validation plan (AC-M4-01/08)

**Status (2026-12-03):** live AI stays **disabled**. Metered authorization stays **USD 0**. SAFE has made no
real inference request, no metered probe and no paid request. AC-M4-01 (recorded real fixtures) and AC-M4-08
(real-model recall) remain **open**. This plan cannot be carried out without the owner decisions in
`docs/m8-owner-decision-package.md`.

## 1. Provider documentation review

Read on 2026-12-03 from Anthropic's public documentation:
- Claude Code: authentication, legal and compliance, costs, data usage, headless, settings;
- the Claude Platform: models overview, pricing, rate limits;
- the Consumer Terms (effective 2025-10-08).

The pages showed no revision dates. These are verified statements of what the pages say. SAFE draws no
conclusions beyond them.

### 1.1 Integration and accounts

| Topic | What the documentation says | Consequence for SAFE |
|---|---|---|
| Authentication paths | Claude Code can use a claude.ai subscription login (Pro/Max/Ultra, Team/Enterprise), a Console login or API key, or cloud-provider credentials (Bedrock, Vertex, Foundry). A subscription bills against the plan; Console keys and cloud providers bill per token | SAFE has three paths: `manual` (owner-operated), `claude_code` (unmodified local binary) and `anthropic_api` (owner API key). Each has its own billing class |
| Third-party products | Subscription OAuth is intended for individuals. Developers building products, including with the Agent SDK, should use API keys. Third-party developers may not offer claude.ai login, route requests through users' subscription credentials, or collect, store or intermediate those credentials | SAFE never reads, stores, forwards or intermediates Claude credentials (project rule; enforced by the environment allowlist test in `tests/test_m4_ai.py`) |
| End-user carve-out | An end user may sign in to the **unmodified** Claude Code binary with their own subscription | This is the `manual` provider, and the only form of the `claude_code` provider SAFE ships: the unmodified binary, the owner's own login, on the owner's own machine |
| Automation on a subscription login | Not addressed explicitly. The Consumer Terms prohibit access "through automated or non-human means" except via an API key or where explicitly permitted. Subscription limits assume ordinary individual use | **Unresolved; owner decision.** SAFE does not claim Anthropic approval for automated `claude -p` runs on a subscription login. The documentation points unclear cases to Anthropic sales/support. The plan below runs the automated subscription step only if the owner decides it is permitted for their account, and recommends the API-key path for automation |

### 1.2 Models (API identifiers and list prices)

| Model | ID | Context / max output | Input / output per MTok | Batch |
|---|---|---|---|---|
| Claude Fable 5.2 (preferred Deep model) | `claude-fable-5-2` | 1M / 128K | USD 8 / 40 | USD 4 / 20 |
| Claude Opus 5.5 | `claude-opus-5-5` | 1M / 128K | USD 4 / 20 | USD 2 / 10 |
| Claude Sonnet 5.5 | `claude-sonnet-5-5` | 1M / 128K | USD 2 / 10 | USD 1 / 5 |

Fable 5.2's availability inside Claude Code on subscription plans was **not verified** in the pages read. The
first manual step (§3) checks it with `/model` in the owner's own session.

### 1.3 Billing paths and the inherited-key risk

- Claude Code authenticates in this order, highest first:
  1. cloud-provider switches;
  2. `ANTHROPIC_AUTH_TOKEN`;
  3. `ANTHROPIC_API_KEY`;
  4. `apiKeyHelper`;
  5. `CLAUDE_CODE_OAUTH_TOKEN`;
  6. profile credentials;
  7. the subscription login.
- In non-interactive mode (`-p`), an `ANTHROPIC_API_KEY` that is present is always used, so a run the owner
  believes is covered by the subscription can be metered.
- **Verified SAFE control.** `build_claude_env` passes an allowlist only: `HOME`, `USER`, `LOGNAME`, `LANG`,
  `LC_ALL`, a fixed `PATH` and Claude Code's privacy switches. No `ANTHROPIC_*`, `CLAUDE_CODE_OAUTH_TOKEN` or
  cloud-provider variables reach the child. A test covers this.
- **Residual risk (owner preflight).** The owner's own Claude Code user settings can define an `env` block or
  an `apiKeyHelper`. SAFE must not read or modify the owner's global Claude configuration, so it cannot rule
  this out. Before any automated run, the owner confirms the active method in their own session (`/status`).
- SAFE also never passes `--bare`, because bare mode ignores the subscription login.

### 1.4 Retention and training

| Account type | Training | Retention |
|---|---|---|
| Consumer (Free/Pro/Max/Ultra, including Claude Code) | Only when the owner's setting allows it | 5 years if allowed, else 30 days |
| Commercial (Team, Enterprise, API) | Not used for training by default | 30 days standard |
| Zero data retention | Claude Code: only for qualified Enterprise organizations. API terms not verified | — |

- **Consequence.** Every disclosure SAFE makes to a provider is governed by the account's terms, not by SAFE.
  SAFE's controls apply before anything is sent:
  - per-target `ai_allowed`;
  - disclosure manifests;
  - redaction;
  - the transmission ledger.
- Live validation uses only synthetic fixtures: no owner project and no private code.

### 1.5 Spending controls

- **API.**
  - The Console supports a monthly spend limit below the tier cap; over the limit, requests return HTTP 400.
  - Workspace limits for Claude Code are checked separately.
  - `--max-budget-usd` and the JSON result's `total_cost_usd` exist. The latter is a client-side estimate at
    list price.
- **Subscriptions.**
  - Usage windows apply.
  - Usage credits are off by default and can carry a monthly limit.
- **SAFE controls.** For each request SAFE records:
  - an estimate before sending, from token counts × list price;
  - a hard ceiling, `ai.budget.metered_authorization_usd` (currently 0);
  - the provider-reported figure afterwards.

  SAFE treats the provider's own limits as the authority. Its ledger is an estimate, not an invoice.

## 2. What live validation must establish

| Criterion | Needs | Fake providers cannot close it because |
|---|---|---|
| AC-M4-01 | Recorded **real** Claude Code result objects parsed by SAFE's adapter | The synthetic fixtures are shaped from documentation, not recorded output |
| AC-M4-08 | Standard-depth recall ≥ 70 % on the M4 fixtures with a real model | The fake provider is a pattern stub; its numbers are not model recall |
| AC-M8-01 (model part) | Deep held-out recall ≥ 75 % (validation-strategy §3), per model | Same |

## 3. Bounded plan, in order

Each stage needs its own recorded owner authorization. Each stops at its own cap and at any unexpected billing
signal.

1. **Stage A: manual Claude Code** (provider `manual`, billing `user_operated`).
   - The owner runs `safe ai export` on a synthetic fixture.
   - The owner pastes the prompt bundle into their own Claude Code session (`/model` shows the chosen model;
     `/status` confirms subscription login and no API key).
   - The owner saves the JSON result, then `safe ai import`s it.
   - Repeat for:
     - 3 Standard requests on the M4 fixtures (Opus 5.5);
     - 3 Deep requests on the held-out set (Fable 5.2, if available in the owner's plan).
   - **Result:** recorded real result objects (AC-M4-01) and a first recall reading. SAFE initiates no
     inference.
2. **Stage B: automated local Claude Code** (provider `claude_code`, the owner's own login).
   - **Precondition:** the owner decides automated use of their subscription login is permitted for them
     (§1.1). Otherwise skip to Stage C.
   - Owner preflight: `/status` shows the subscription; no `apiKeyHelper` or `env` key in their settings.
   - Set `ai.claude_code.executable` to the unmodified binary; enable the provider; keep metered
     authorization at USD 0 (subscription usage only).
   - Cap: 20 requests and 2 hours per stage.
   - Stop at once if a result reports `total_cost_usd` together with an API key source, or if any request
     reports an unexpected auth method.
3. **Stage C: optional API** (provider `anthropic_api`, billing `api_metered`).
   - The owner creates a dedicated Console workspace with a monthly spend limit, e.g. USD 25, and records:
     - `ai.budget.metered_authorization_usd` (e.g. 20);
     - `authorized_by` and `authorized_at`.
   - The official SDK is installed into SAFE's environment as an optional extra (pinned, two-week buffer).
   - Runs the Standard (AC-M4-08) and Deep held-out (AC-M8-01) recall measurements. Batch pricing is used
     where latency allows.
   - **Indicative cost** (for the owner's budget decision only; the actual cost is measured):
     - one Deep pass over the held-out set at roughly 25k input and 4k output tokens per request, 30
       requests, on Fable 5.2: 30 × (0.025 × 8 + 0.004 × 40) ≈ USD 11;
     - Batch halves this.
4. **Reporting.**
   - Per model, depth and stage, report: recall, precision, unsupported, cost (estimate and provider
     figure) and the requests made.
   - Fake-provider results are never mixed in.
   - The thresholds are not tuned to the held-out set.

## 4. Stop conditions (all stages)

- Any request against a non-synthetic target.
- A billing method other than the authorized one.
- Cumulative estimate above the stage cap.
- A provider error indicating account restriction.
- Any model output proposing actions outside SAFE's tool authorization. This is recorded as a finding; the
  engine already denies such actions.
