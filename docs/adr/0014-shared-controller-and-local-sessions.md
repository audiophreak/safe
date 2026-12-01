# ADR-0014: Shared engine controller; sessions and launch tokens in the state database

- **Status:** Accepted (M1)
- **Date:** 2026-12-01

## Context

M0 planned that the CLI talks to the running service through a CLI token and falls back to direct
engine calls, and that `safe serve` writes the one-time launch token to a 0600 file.

## Decision

1. **One controller, two front ends.** `safe_framework.engine.controller` implements every
   lifecycle operation. The CLI calls it directly; the FastAPI routes call the same functions.
   Both write the same SQLite store with the same transactions and transition checks, so the
   behaviour is identical whether or not the service runs (ARC-02). The CLI uses the HTTP API with
   the bearer CLI token only for service management (`safe shutdown`); `safe status --service`
   validates the recorded service identity.
2. **Launch tokens are minted by `safe open` directly in the state database** (SHA-256 hash,
   120 s lifetime, single use, enforced by one conditional `UPDATE`). No launch-token file exists,
   so there is no long-lived bearer secret on disk for the browser path. The raw token only
   appears in the URL fragment, which browsers do not send to servers or in `Referer`.
3. **Sessions are stored hashed in the database** with sliding idle expiry, so a service restart
   does not log the console out (HOST-09/10). The CSRF token is stored as issued (it is not an
   authenticator on its own).
4. **CLI token**: 256-bit, regenerated at every `safe serve`, written 0600 to `run/cli-token`; the
   service holds only its hash.

## Consequences

- Equivalent trust: the database and token file are both private to the same user (0600 in 0700
  directories). Same-user malware is outside the defended boundary (threat-model T22).
- `safe open` needs read/write access to the state database (it is the same user by definition).
