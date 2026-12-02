# ADR-0018: Testing capabilities and aggressiveness policies independent of depth and authorization

- **Status:** Accepted as design (owner requirements amendment, 2026-12-01); schemas M2, enforcement M5
- **Date:** 2026-12-01

## Context

Depth (quick/standard/deep) previously implied which phases ran. The owner requires independent
selection of testing disciplines and of how aggressively SAFE may interact with running targets,
with production restricted by default.

## Decision

1. Four independent axes: depth, capabilities, aggressiveness policy, authorization. The effective
   permission of an action is their intersection; none implies another.
2. Five policy levels: P1 passive observation, P2 non-invasive verification, P3 active
   vulnerability discovery (explicitly **not** passive or risk-free), P4 interactive exploit
   validation (per-action approval), P5 autonomous exploit validation inside pre-authorized,
   bounded rules of engagement.
3. **Environment ceilings in code**: production defaults to P1 and is capped at P2 with a separate
   production authorization; production exploitation (P4/P5), P3 on production and destructive
   testing are disabled in v1 by a code constant. Staging is capped at P4; P5 only in disposable,
   digest-pinned environments (replicas, macOS I3 VMs).
4. Static capabilities (SAST, SCA, secrets, IaC/config, container scanning, AI white-box) do not
   touch running systems and are not governed by policy levels.
5. Excluded capabilities are reported NOT TESTED with the excluding axis as the reason.

## Consequences

- Supersedes the M0 rule "no testing of production instances" with: production only under a
  separate authorization, P1/P2 only, in v1. The rules of engagement are updated accordingly.
- DYN-04 isolation requirements apply to P3+ actions; P1/P2 on staging/production have their own
  controls (rate limits, read-only methods, no real user credentials, abort on error bursts).
- Details: [targets-and-testing-policies.md](../targets-and-testing-policies.md) §1, §3, §4.

## Amendment (2026-12-02, owner)

Isolation is proportional to operation risk (ISO-01…03, §2.6): read-only inspection (R0: static
analysis, binary inspection, code-signature and entitlement checks) never requires a VM; native
exploit validation (R3) keeps the disposable macOS VM (I3) requirement.
