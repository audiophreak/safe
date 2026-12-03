# Release governance (M7)

Design: [ADR-0030](adr/0030-release-gate-and-risk-acceptance.md).

## Decisions

`safe gate evaluate asm_… [--record]` shows the release decision; the console's Reports & release page shows
the same decision. Possible decisions:

- `GO`
- `CONDITIONAL GO`
- `NO-GO`
- `INSUFFICIENT EVIDENCE`
- `NOT_ASSESSED`, for simulated assessments

The evaluation is a pure function of the assessment's evidence, the versioned release policy and the time.
Every result carries:

- the policy id, version and SHA-256;
- an order-independent SHA-256 of its inputs;
- every applicable reason, ordered by precedence.

### Precedence (first match decides; all reasons are shown)

1. **NOT_ASSESSED**: the assessment was simulated.
2. **NO-GO**:
   - an open *established* finding (runtime- or source-confirmed by default) of a blocking severity
     (critical or high by default) without a valid risk acceptance;
   - a failed mandatory control without a valid acceptance;
   - an acceptance above the policy's severity limit.

   Incomplete coverage never masks this.
3. **INSUFFICIENT EVIDENCE**:
   - the assessment did not complete;
   - the target identity is unbound;
   - a mandatory control was not (fully) verified;
   - fewer requirements were verified than the policy requires;
   - an unverified finding of a severity that needs verification (critical by default) is open.
4. **CONDITIONAL GO**:
   - accepted risks;
   - unverified high or medium findings;
   - findings awaiting validation (any non-info severity);
   - completion with limitations;
   - coverage below the policy's GO fraction (100 % by default);
   - fixes claimed but not verified;
   - established findings dismissed as false positives;
   - acceptances that did not apply.
5. **GO**: none of the above.

## Release policies

The built-in policy is `safe-default` 1.0.0 (`safe gate policy --json`). An owner policy is a private (0600)
YAML file named in `governance.release_policy_file`; it is validated with unknown keys refused
(`safe gate policy --validate FILE`). A policy cannot declare model agreement, suspected or refuted findings
as established.

| Field | Default |
|---|---|
| `blocking_severities` | critical, high |
| `established_classes` | runtime_confirmed, source_confirmed |
| `unverified_insufficient_severities` | critical |
| `unverified_conditional_severities` | high, medium |
| `mandatory_controls` | none (e.g. `owasp-asvs:V6.2.1`, `check:gitleaks.detect`) |
| `minimum_verified_requirements` | 1 |
| `go_requires_verified_fraction` | 1.0 |
| `risk_acceptance_max_severity` | high |
| `risk_acceptance_max_days` | 180 |
| `allowed_assessment_states` | COMPLETED, COMPLETED_WITH_LIMITATIONS |

## Risk acceptance (owner only)

Accept a risk from the CLI with `safe risk accept asm_… --ref … --justification … --compensating … --residual-risk … --expires … --review-by …`,
or on the console's Risk & remediation page with the typed confirmation `ACCEPT`.

- **Required fields.** Every field is required. The owner identity comes from `governance.owner_identity`.
  Compensating controls may be an explicit "none".
- **Binding.** An acceptance binds to the exact target version (snapshot SHA-256) and to the policy.
  - It does not carry over to a changed target.
  - It never changes a finding or a control result; an accepted blocking item gives CONDITIONAL GO at best.
- **Lifecycle.**
  - Expiry ends qualification at the exact instant.
  - `safe risk review` records a review and never extends the acceptance.
  - `safe risk revoke` stops qualification immediately; the record stays.

## Dispositions and remediation

| Command | Effect |
|---|---|
| `safe findings disposition asm_… REF false_positive\|fix_claimed\|reopened --reason …` | History is kept in the audit chain. A claimed fix opens a remediation record |
| `safe remediation verify rem_… --with asm_<later>` | Verifies a claimed fix against a later assessment (rules below) |

A remediation becomes `fixed_verified` only when all of these hold:

- the later assessment is of the same target and is non-simulated and completed;
- it assessed a **changed** version;
- the finding is absent there;
- the deterministic tool that found it ran successfully there, or the runtime validation refuted it.

Otherwise the result is `still_present` or `inconclusive`. In particular, a model no longer reporting a
claim is never verification. A verified fix applies to the later version, not to the version originally
assessed.

## Who can decide

Only the owner can make governance decisions, either at the CLI or through an authenticated console session
with CSRF protection and typed confirmations.

- The CLI bearer token, which automation may hold, cannot record governance decisions through the API.
- Models, providers, scanners and dynamic proposals have no code path into governance; a test enforces that
  those packages never import it.
- Every decision is in the hash-chained, append-only governance audit (`safe verify`, report `audit` section).
