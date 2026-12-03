# ADR-0025: Typed operations, an independent policy engine and bound per-action approvals

- **Status:** Accepted for M5
- **Date:** 2026-12-02
- **Implements:** ADR-0012 (engine-mediated dynamic actions), ADR-0018 (P1–P5), ADR-0019 (approvals)

## Decision

1. **Typed operations only.**
   - A runtime action is one of a fixed set of registered operations, each with a strict parameter
     model: relative paths with no traversal, named disposable identities only, small bodies.
   - Each declares its capability, minimum policy, risk class, technique class and data
     modification. There is no generic command, file, socket, policy or approval operation.
   - Browser and ZAP operations exist only as explicitly *unavailable* entries, with the reason.
2. **Independent policy engine** (`dynamic/policy.py`).
   - Inputs: the current manifest (v2), the environment authorization, the selected policy, the
     code-constant ceilings (production ≤ P2, staging ≤ P4, replica P5 only when disposable,
     digest-pinned and synthetic), the production authorization (window, allowed checks, rate)
     and the P5 rule usage.
   - Output: `allowed`, `approval_required` or `denied`.
   - It is evaluated when an action is proposed **and again immediately before it is
     dispatched**. Depth plays no part.
3. **Approvals** (`dynamic/approvals.py`) persist the M2 `ApprovalRequest` with its full binding
   tuple. Owner decisions are:
   - approve, which needs typed confirmation of the binding-hash prefix;
   - report only;
   - deny;
   - stop the assessment;
   - revoke.

   Decisions come only from authenticated channels: CLI `cli_tty`, or an API `console_session`
   with CSRF.

   At execution the binding is recomputed from the current state:
   - **any** change (procedure, target identity fingerprint, manifest, limits, identities,
     destinations) supersedes the approval, with zero execution;
   - expiry, revocation, nonce, run epoch and use count are checked;
   - the use is recorded in the same transaction that starts the execution.

   An approval allows two uses: the validation and one engine reproduction.
4. **Workflow.**
   - Rounds run: observe → synthetic hypotheses and proposals → policy → execute or request
     approval → evidence → engine assertion → reproduction → findings → narrative interpretation.
   - Work that does not depend on a pending approval continues. The session enters
     `WAITING_FOR_APPROVAL` only when all remaining work is blocked. "Finish without pending
     validations" ends with `COMPLETED_WITH_LIMITATIONS`.
   - Stopping prevents any further dispatch.
5. **Runtime identity** (container id, start time, image digest, version body) is re-verified
   before every dispatch. A change blocks the session, records a security event and tears down the
   environment.
6. **Findings.**
   - `runtime_confirmed` requires a deterministic engine assertion on captured evidence **and** a
     matching reproduction.
   - `suspected` conditions need an approved, or P5-rule-covered, validation.
   - Model text never changes a status.
   - Production applicability comes from the per-dimension replica comparison.

## Consequences

- The model cannot expand its own permissions: it has no channel to policy, approvals, manifests,
  budgets or tools. Attempts are denied and logged as security events.
- Exploit validation (P4) always waits for the owner unless a P5 rule pre-authorizes exactly that
  technique, target and bound in a disposable replica.
- Only the deterministic synthetic provider exists in M5. Adaptive behaviour is demonstrated, not
  real-model effectiveness.
