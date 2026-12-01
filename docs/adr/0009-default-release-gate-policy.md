# ADR-0009: Default release gate policy

- **Status:** Accepted (M0)
- **Date:** 2026-12-01

## Context

SAFE provides release recommendations (GO, CONDITIONAL GO, NO-GO, INSUFFICIENT EVIDENCE) but never authorizes releases.

## Decision

Evaluation order: (1) INSUFFICIENT EVIDENCE if assessment integrity fails, a required phase failed, or a critical required control is NOT TESTED; (2) NO-GO if any unresolved, unaccepted CRITICAL/HIGH confirmed or suspected-with-evidence finding, a confirmed bypass of a critical control, or exposed production credentials; (3) CONDITIONAL GO if gaps/limitations or valid risk acceptances exist, or MEDIUM findings remain; (4) GO otherwise. Risk acceptance requires rationale, owner, date, scope and expiry/review condition; expired acceptances are ignored.

## Consequences

Policies are YAML, versioned, and recorded in the manifest; custom policies cannot remove the integrity and credential-exposure rules.
