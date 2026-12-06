# Release gates

`safe gate evaluate` turns an assessment's evidence into a release recommendation under a versioned policy. The
result is a pure function of the evidence, the policy and the time: the same inputs always give the same decision,
and every reason is shown.

```bash
safe gate evaluate asm_…            # show the decision and every reason
safe gate evaluate asm_… --record   # record it as your decision (audited; needs governance.owner_identity)
safe gate policy                    # the effective policy (built-in: safe-default 1.0.0)
safe gate policy --validate my-policy.yaml
```

## Decisions

The first matching rule decides; all reasons are listed.

1. **`NOT_ASSESSED`.** The assessment was simulated.
2. **`NO-GO`.** Any of:
   - an open established finding (runtime- or source-confirmed) of a blocking severity (critical or high by default)
     without a valid risk acceptance;
   - a failed mandatory control without a valid acceptance;
   - an acceptance above the policy's severity limit.

   Incomplete coverage never masks a NO-GO.
3. **`INSUFFICIENT EVIDENCE`.** Any of:
   - the assessment did not complete, or the target identity is unbound;
   - a mandatory control was not verified;
   - fewer requirements were verified than the policy requires;
   - an unverified critical finding is open.
4. **`CONDITIONAL GO`.** Any of:
   - accepted risks;
   - unverified high or medium findings, or findings awaiting validation;
   - completion with limitations;
   - coverage below the policy's GO fraction;
   - claimed but unverified fixes, or established findings dismissed as false positives.
5. **`GO`.** None of the above.

!!! warning "A GO is not a security certificate"
    `GO` means that, under the policy, the evidence SAFE gathered shows no blocking problem. It does not mean the
    application is secure. SAFE's coverage is limited ([Coverage](coverage.md), [Known limitations](limitations.md)),
    and AI findings never block a release on their own because they are never established.

## Release policies

The built-in policy is `safe-default` 1.0.0. You can name your own policy file in `governance.release_policy_file`:
a private (0600) YAML file, validated with unknown keys refused.

| Field | Default |
|---|---|
| `blocking_severities` | critical, high |
| `established_classes` | runtime_confirmed, source_confirmed |
| `unverified_insufficient_severities` | critical |
| `unverified_conditional_severities` | high, medium |
| `mandatory_controls` | none (for example `owasp-asvs:V6.2.1`, `check:gitleaks.detect`) |
| `minimum_verified_requirements` | 1 |
| `go_requires_verified_fraction` | 1.0 |
| `risk_acceptance_max_severity` | high |
| `risk_acceptance_max_days` | 180 |
| `allowed_assessment_states` | COMPLETED, COMPLETED_WITH_LIMITATIONS |

A policy cannot declare model agreement, suspected findings or refuted findings as established.

## Risk acceptance (owner only)

```bash
safe risk accept asm_… --ref static:<fingerprint> --justification "…" --compensating "WAF rule 12" --residual-risk "…" --expires 2027-03-01T00:00:00Z --review-by 2027-02-01T00:00:00Z
safe risk list
safe risk review rsk_… --note "Reviewed; unchanged."
safe risk revoke rsk_… --reason "…"
```

- **Required fields.** Every field is required; use `--compensating none` if there is no compensating control.
- **Binding.** An acceptance binds to the exact target version and policy, and never carries over to a changed
  target.
- **No effect on findings.** It never changes a finding or a control result; an accepted blocking item gives at best
  `CONDITIONAL GO`.
- **Expiry.** It expires at the exact instant. A review never extends it, and revocation applies immediately.
- **Where to decide.** Only you can record governance decisions, at the CLI or in an authenticated console session.
  Models, providers, scanners and dynamic proposals have no code path into governance.
