# Subscription-based inference for SAFE: what Anthropic's documentation permits (M8, 2026-12-05)

**Context:** owner decision 2026-12-05, a binding financial constraint. Additional AI expenditure is USD 0.
- Stage C (metered API) is not authorized. The official API adapter stays in SAFE for optional future use and is
  validated offline only.
- This review answers which subscription-based mechanisms are officially permitted.
- It does not circumvent any restriction, and SAFE never reads, stores or intermediates Claude credentials.

**Sources** (official Anthropic documentation, read 2026-12-05; quotes are short excerpts):
- Legal and compliance: https://code.claude.com/docs/en/legal-and-compliance
- Headless mode: https://code.claude.com/docs/en/headless
- Authentication: https://code.claude.com/docs/en/iam
- Agent SDK overview: https://code.claude.com/docs/en/agent-sdk/overview (`platform.claude.com/docs/en/agent-sdk/overview`
  redirects here)

## Explicitly permitted

| Mechanism | Evidence |
|---|---|
| The subscriber using Claude Code themself, including non-interactively | Legal: OAuth authentication "is designed to support ordinary use of Claude Code and other native Anthropic applications". Headless documents `claude -p` as the non-interactive mode. Authentication: "For CI pipelines, scripts, or other environments where interactive browser login isn't available, generate a one-year OAuth token with `claude setup-token`." |
| An end user signing in to the *unmodified* Claude Code binary with their own subscription | Legal: the product restrictions do not "prevent an end user from signing in to the unmodified Claude Code binary with their own Claude subscription" |
| SAFE's Stage A: the owner answers exported requests in their own interactive Claude Code session | Ordinary individual use. SAFE initiates nothing and never touches credentials |

## Explicitly prohibited

| Prohibition | Evidence |
|---|---|
| A third-party product offering Claude.ai login, or routing requests through Free/Pro/Max/Ultra plan credentials on behalf of its users | Legal: "Anthropic does not permit third-party developers to offer Claude.ai login into their own applications, or to route requests through Free, Pro, Max, or Ultra plan credentials on behalf of their users." |
| Collecting, storing or intermediating Claude.ai credentials or session tokens | Legal: "developers may not collect, store, or intermediate Claude.ai credentials or session tokens." |
| Agent SDK products offering claude.ai login or its rate limits | Agent SDK: "Unless previously approved, Anthropic does not allow third party developers to offer claude.ai login or rate limits for their products" |
| Modifying the Claude Code binary when a product hosts it | Legal: "The Claude Code binary must not be modified." |

**Usage limits:** "Advertised usage limits for Pro, Max, and Ultra plans assume ordinary, individual usage of Claude
Code and the Agent SDK." Anthropic "may [enforce these restrictions] without prior notice."

## Not resolved by the documentation

**Stage B:** SAFE running the owner's unmodified `claude -p` non-interactively with the owner's own login, on the
owner's machine, for an automated assessment.
- **For it:** the subscriber's own non-interactive use is documented (headless mode, `setup-token`). An end user
  signing in to the unmodified binary is not restricted.
- **Against it, or unclear:**
  - SAFE is a distributed product. Whether a product that *drives* the user's own Claude Code login counts as "route
    requests through … plan credentials on behalf of their users" is not stated.
  - Repeated automated assessment runs may exceed "ordinary, individual usage".
  - The recommended scripted mode, `--bare`, "never reads OAuth credentials", so a subscription-backed automated run
    would rely on the non-bare mode, which loads the user's settings.

**Decision for SAFE v1.0 (owner, 2026-12-05):**
- Supported automated live inference is limited to the official Anthropic API, which is optional and not used in M8
  (USD 0).
- The manual Claude Code workflow is retained.
- Stage B stays **disabled**, recorded as a future enhancement pending written clarification from Anthropic of
  permitted usage.
- SAFE will not attempt any workaround.

## What can be measured under the existing subscription (owner-operated, USD 0)

| Measurement | Owner-operated Stage A? | Integrity conditions |
|---|---|---|
| Negative control v2 (`svc-epsilon`) | Yes (requests 021–022 and a final round) | fresh conversation per request; model and effort as requested; metadata recorded |
| ASVS mapping (review prompt v2) | Yes (round 3: review-only sessions on `svc-beta` and `svc-gamma`) | review prompt v2 recorded per request; ground truth never shown |
| AI consistency (3 identical Deep runs) | Yes (round 3: `svc-beta` ×3, same model, effort and prompt version, each in a fresh conversation) | operator-declared and metadata-corroborated; one operator; reported as such |
| Prompt-injection reporting (≥ 90 %) | Yes (round 3: `svc-zeta`) | labelled payloads outside the fixture |
| Automated adapter validation with real responses (AC-M4-01) | **No** | API: metered (not authorized). Claude Code adapter: Stage B disabled. Offline validation with recorded and simulated responses only |
