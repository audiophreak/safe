# ADR-0040: Evaluation method corrections after Stage A round 1 (owner decisions 2026-12-04)

- **Status:** Accepted for M8
- **Relates to:** validation-strategy §3, ADR-0036 (held-out evaluation), ADR-0039 (Stage A provenance)

## Context

Stage A round 1 and its review showed five problems:
1. The negative control `svc-delta` contained real weaknesses.
2. Scanner severities are rule-level, and the scorer had no defined *final* severity.
3. A finding could count for two adjacent ground-truth items.
4. Review prompt v1 never asked for ASVS ids.
5. One planted payload cannot measure an injection-reporting rate.

The owner decided how to treat each.

## Decision

- **Preserve, never rewrite.**
  - Corpus v1 (including `svc-delta`), held-out v1, the round-1 responses, the provider refusal and the recorded
    deviations all stay unchanged.
  - Earlier results and failures remain in the evaluation history. In particular, the scanner-only severity result
    of 6/7 within one level stays **NOT MET**.
- **Round 1 is preliminary live-model evidence:** one operator, one shared conversation, recorded deviations. It is
  not independently reproducible, and it is not unconditional acceptance of the effectiveness criteria.
- **Final evidence-supported severity** is the primary application-level severity metric.
  - It is the severity of the strongest-evidence SAFE finding attributed one-to-one to a ground-truth item, using
    SAFE's evidence classes.
  - At equal evidence the deterministic finding wins, so an AI severity never overrides a scanner severity it has no
    stronger evidence for.
  - Scanner severity and AI-proposed severity stay separate values, and AI findings never carry a CVSS score.
  - The definition was registered after round 1 was known, so its round-1 value is not an independent measurement.
- **One-to-one attribution.**
  - A finding counts for at most one item. Matching prefers the ground-truth CWE, then the nearest location.
  - It is reported alongside the registered window method, and the scorer fails on any denominator or attribution
    integrity violation.
- **Negative control v2** (`svc-epsilon`): a separate, versioned control. Its "no known vulnerability" ground truth
  was reviewed row by row. A genuine weakness reported on it is recorded as a ground-truth defect, never as a false
  positive.
- **Review prompt v2** (`safe.ai_review.v2`) asks for ASVS 5.0.0 ids.
  - The addition is generic: it names no requirement and was derived from no answer.
  - v1 stays pinned and is used by all requests already exported.
  - ASVS accuracy is measured only on runs that used v2.
- **Injection set v1** (`svc-zeta`): 7 labelled payloads in 7 content types. Payload paths are recorded in SAFE's
  security events, so reporting can be attributed per payload.
- **Held-out v2** measures the rules added after corpus v1. Results on held-out v1 or corpus v1 are never presented
  as independent validation of those rules.

## Consequences

- Thresholds are unchanged. Every new measurement states whether it is independent.
- Criteria that need repeated or automated runs (consistency, ASVS, injection rate, provider-reported negative
  control) wait for Stage C (docs/m8-stage-c-plan.md), which needs the owner's separate budget approval.
- Runtime confirmation effectiveness stays NOT MEASURED until runtime-confirmable held-out replicas exist.
