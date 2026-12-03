# ADR-0030: Deterministic release gate, auditable risk acceptance and owner-only governance

- **Status:** Accepted for M7
- **Date:** 2026-12-03
- **Relates to:** ADR-0029, ADR-0016 (billing and model authority), ADR-0018 (production restrictions)

## Context

M7 must produce GO, CONDITIONAL GO, NO-GO and INSUFFICIENT EVIDENCE decisions, with NOT_ASSESSED for
simulations. The decisions must:

- follow deterministic precedence;
- never let incomplete coverage mask an established blocking vulnerability;
- support risk acceptance that never converts a failure into PASS or erases a finding;
- keep models out of every governance decision.

## Decision

1. **Versioned policy.**
   - `ReleasePolicy` (`safe-default` 1.0.0, or an owner YAML file referenced from configuration) is a
     strict model hashed with SHA-256.
   - The model refuses `model_corroborated`, `suspected` or `refuted` as established classes.
2. **Precedence.** The first match wins, and every reason is still reported:
   1. NOT_ASSESSED: the assessment was simulated.
   2. NO-GO: an open, established, blocking-severity finding or a failed mandatory control without a valid
      acceptance, or an acceptance above the policy limit.
   3. INSUFFICIENT EVIDENCE: an incomplete assessment, an unbound target identity, an unverified mandatory
      control, too little verification, or an unverified critical finding.
   4. CONDITIONAL GO: accepted risks, unverified high or medium findings, findings awaiting validation,
      limitations, incomplete coverage, unverified fixes, or dismissed established findings.
   5. GO.

   The evaluation is a pure function of the inputs, the policy and `now`. Its inputs hash does not depend
   on input order.
3. **Risk acceptance.**
   - Every field is mandatory: owner identity from configuration, references, justification, compensating
     controls (an explicit "none" is allowed), residual risk, expiry and review date.
   - Expiry is within the policy maximum (default 180 days); the review date lies between now and the expiry.
   - An acceptance binds to the exact target version (the snapshot SHA-256) and is limited to the policy's
     maximum severity (default high).
   - Reviews never extend an acceptance. Revocation is immediate. Expiry ends qualification at the exact
     instant.
   - An accepted blocking item yields at best CONDITIONAL GO.
4. **Dispositions.**
   - `false_positive`, `fix_claimed` and `reopened` follow allowed transitions, each with a reason.
   - Fixes are verified only by re-assessment. Verification requires:
     - the same target, a later, completed, non-simulated assessment of a changed version;
     - the finding absent there;
     - and the same deterministic tool succeeded there, or runtime validation refuted the finding.
   - A model no longer reporting a claim is `inconclusive`.
   - A verified fix applies to the later version, never to the assessed one.
5. **Owner-only writes.**
   - Every governance write takes an `OwnerActor`, which only CLI command handlers and authenticated
     console sessions (CSRF, plus typed confirmations for acceptance and decision recording) construct.
   - The CLI bearer token, which automation may hold, cannot make governance decisions through the API.
   - The AI, adapter, dynamic and scanner packages never import governance; a test enforces this.
6. **Audit chain.**
   - Every governance write appends a hash-chained `governance_audit` entry in the same transaction.
   - Triggers make the table append-only. `safe verify` recomputes the chain; reports embed its head.
7. **Settings.** The console edits only model routes and effort, concurrency, keep-awake and owner
   identity, with full backend validation. Provider enablement, budgets, billing, network settings and the
   policy file stay CLI or configuration-file only.

## Consequences

- AC-M7-01/02/05/06/09 are met on synthetic data, with 26 scripted gate scenarios.
- **Residual:** an attacker with write access to the database *and* to SAFE's code can rewrite and re-chain
  history. The chain detects corruption and unsophisticated edits, and exported heads anchor it externally
  (R-53).
