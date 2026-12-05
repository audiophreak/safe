# ADR-0042: SAFE v1.0 automated inference scope; AC-M4-01 scope decision

- **Status:** Accepted for M8 (owner decisions of 2026-12-05: the v1.0 inference scope, and the binding USD 0 limit on
  additional AI expenditure)
- **Relates to:** ADR-0016, ADR-0022, ADR-0038, ADR-0039, docs/m8-subscription-inference-review.md

## Decision

**Automated live inference in SAFE v1.0 is the official Anthropic API only** (`anthropic_api`).
- It stays implemented, streamed and validated offline, for optional use.
- It is not used in M8: additional AI expenditure is USD 0, so no metered call is made.

**The manual Claude Code workflow is retained:**
- the owner answers exported requests in their own interactive session;
- results are operator-declared and corroborated by session metadata (ADR-0039).

**Stage B is disabled in v1.0** (SAFE running `claude -p` with the user's subscription login).
- It is recorded as a future enhancement, pending written clarification from Anthropic of permitted usage.
- SAFE never routes requests through, collects, stores or intermediates subscription credentials, and attempts no
  workaround.

## AC-M4-01 scope decision

**Original requirement, preserved:** "Fake-adapter contract suite green; recorded real stream fixtures parsed".

| Part | Status | Basis |
|---|---|---|
| Fake/manual contract suite | **Met** | `tests/test_m4_ai.py` |
| Real model output parsed through the manual workflow | **Met** | 20 real Fable 5.2 / Opus 5.5 answers imported in Stage A (rounds 1–2), schema-validated |
| API adapter: real streamed responses parsed | **NOT MET: not validated live.** | Offline only: the pinned SDK with recorded/simulated server-sent events (success, refusal, truncation, mid-stream cancellation) and HTTP error mapping. Live validation needs metered inference, which is not authorized at USD 0 |
| Claude Code adapter: real stream fixtures | **DEFERRED SCOPE** (not in v1.0) | Stage B disabled (this ADR). Tested only against a local stub; never reported as passed |

**Consequence for acceptance:**
- AC-M4-01 cannot be fully satisfied under the USD 0 constraint. Only the owner can resolve that:
  - authorize a minimal metered API validation; or
  - accept the API adapter as *offline-validated only* for v1.0, recorded as a limitation and not as a pass.
- No part above is reported as passed without the evidence named.

## Addendum 2026-12-05: included API credits (ADR-0044)

- **The owner linked a Console organization to the Max plan.** Its monthly included API credits fund API inference
  at USD 0 additional expenditure.
- **The automated official API is the preferred route** for the remaining live measurements. It runs once the owner
  completes one checkpoint: billing verification, Keychain key, and a typed included-credit authorization.
- **Stage B stays disabled.** Stage A stays a supported manual workflow and fallback. Round 3 is suspended, preserved
  and not deleted.
- **AC-M4-01 (API part) changes status:** from "cannot be satisfied at USD 0" to "pending authorization". It is not
  marked met until streamed API evidence exists.
