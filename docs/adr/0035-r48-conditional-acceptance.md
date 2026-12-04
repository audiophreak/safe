# ADR-0035: Narrow conditional acceptance of residual risk R-48

- **Status:** Accepted for M8 (owner decision in the M8 assignment)
- **Date:** 2026-12-03
- **Relates to:** ADR-0031 (relay local access control), R-44, R-48

## Decision

- **What is accepted.** The owner conditionally accepts R-48 **only** for malicious software running as the
  same user that has *already* gained the ability to debug or inject into SAFE's processes.
- **Record.** The acceptance is recorded in `docs/risk-acceptances/R-48.json`:
  - prerequisites, scope and justification;
  - compensating controls;
  - review date 2027-06-03;
  - revocation conditions.
- **What is not accepted:**
  - ordinary unauthorized local connections;
  - token leakage;
  - malicious web origins;
  - cross-assessment access;
  - arbitrary network destinations;
  - any vulnerability that would let an attacker *gain* that process access.
- **Testing.** Each excluded condition is tested independently in `tests/test_m8_r48.py`.
- **R-44.** The R-44 mitigation stays in force.

## Consequences

Any failure of the excluded-condition tests revokes the acceptance. A change to the relay transports requires
re-review before the review date.
