# ADR-0038: Fable 5.2 routing, versioned model identities and API credentials via Keychain

- **Status:** Accepted for M8 (owner decision 2026-12-04)
- **Relates to:** ADR-0022, ADR-0023, D3, D5

## Decision

- **Routing.**
  - Standard and Deep reviews: Claude Fable 5.2 at High effort.
  - Complex reasoning: Extra High.
  - Challenge: Opus 5.5, independently selectable.
  - Quick assessments: no AI phases.
- **Versioned identities.** Routes must name explicitly versioned model identities; aliases are refused. Requested
  and effective models are recorded per request, and any substitution is refused.
- **Stage C provider.** It uses the official Anthropic SDK 2.9.0 (optional extra `api`, lockfile hashes).
  - The API key is read at request time from SAFE's own Keychain item. The owner creates it interactively with
    `security add-generic-password ... -w`, so the key never appears on a command line, in a file or in chat.
  - An environment variable is an explicit opt-in. An inherited `ANTHROPIC_API_KEY` is never used implicitly.
  - The client gets an explicit base URL, so `ANTHROPIC_BASE_URL` cannot redirect it.
  - Server-side fallbacks are never sent.
- **Stage A** is owner-operated: SAFE initiates no inference and never reads Claude subscription credentials.
- **Stage B** (automated `claude -p` on a subscription) stays disabled until permitted use is established.

## Consequences

- Fable 5.2 requires 30-day provider retention. SAFE never sends a target with a zero-data-retention requirement
  to it.
- Manual (Stage A) results are operator-declared and never close adapter criteria.
