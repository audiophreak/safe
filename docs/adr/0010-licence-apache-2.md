# ADR-0010: Apache License 2.0

- **Status:** Accepted (owner decision D2, 2026-12-01)
- **Date:** 2026-12-01

## Context

The repository will be public. The owner's other projects use MIT.

## Decision

SAFE's own code and documentation are licensed under Apache-2.0 (canonical text in `LICENSE`,
SHA-256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`; package metadata
`license = "Apache-2.0"` with `license-files = ["LICENSE"]`). Contributions under DCO sign-off.

## Consequences

- The licence covers SAFE's own work only. Third-party dependencies and standards catalogs keep
  their own licences; they are reviewed separately in
  [third-party-licensing.md](../third-party-licensing.md). In particular, OWASP ASVS (CC BY-SA 4.0)
  is never vendored into the Apache-2.0 tree without a recorded decision (M2).
- See public-repository-governance §1 for the trade-off table.
