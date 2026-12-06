# M8 Stage E results: contextual severity rubric, independent evaluation and regression

- **Run:** `safe-m8-stage-e-20261206T150315Z-027e90`, 2026-12-06, commit `27f400f`.
  - Manifest: `m8-stage-e-manifest-v1`, sha256 `68461fe5…2381`.
  - Authorization: by the owner at 15:01:00Z, for that sha256 only
    (`safe-m8-stage-e-authorize-20261206T145710Z-f94e92`).
- **Rules:**
  - Registered plan: docs/m8-severity-evaluation-plan.md, method ADR-0047 (rubric docs/m8-severity-rubric.md).
  - The method was committed in `af33ffc` before the independent set was read.
  - The owner's reference decisions were committed in `27f400f` before anything was sent.
  - Nothing was tuned, rescored, re-run or re-referenced after the results were seen.
- **Root cause of the earlier result:** docs/m8-severity-root-cause.md.

## 1. Execution and credits

| Check | Result |
|---|---|
| Offline preflight (authorization, manifest sha256, Keychain item present, ceiling, FIRST tables) | passed before anything was sent |
| Sessions | 3 of 3 finished: the `svc-beta` pilot was accepted, then `svc-kappa` and `svc-lambda`. All three ended `COMPLETED_WITH_LIMITATIONS` with every AI work unit settled |
| Inference requests | **14** (manifest: expected 15, at most 17). 12 succeeded, 1 refused, 1 invalid output; 0 retries; no fallback provider |
| Refused | `svc-kappa` architecture request: provider refusal, category `cyber`. The threat model, which depends on it, was not sent. The review and both challenges completed |
| Invalid output | `svc-lambda` threat model was truncated at the 32,000-token output limit. It was charged and not used. The review and both challenges completed |
| Effective model = requested | 14/14 (Fable 5.2 for architecture, threat model and review; Opus 5.5 for the challenge, prompt v3) |
| Usage | breakdown 14/14, no anomalies; 255,586 input and 209,996 output tokens |
| Earlier record (Stage C/D) | unchanged: 472 of 472 earlier evidence and result files byte-identical before and after the run |

Neither failed request affects the severity measurement: severity comes from the review and the challenge, which
completed in every session. Both failures are recorded as AI response-completeness limitations of Stage E.

| Credits (included Max-plan API credits; SAFE's estimates, the Console is authoritative) | USD |
|---|---|
| Cumulative ceiling (first authorized 2026-12-05T16:23:41Z, unchanged) | 40.00 |
| Stage C | 10.97 |
| Stage D | 9.60 |
| Stage E | 8.91 |
| **Cumulative** | **29.48** |
| Left under the ceiling | 10.52 |
| Additional (out-of-pocket) expenditure | **0** |

## 2. Reference inventory (`severity-independent-v1`, frozen before the run)

- **Authorship:** 34 items in two synthetic services.
  - Authored by a context-isolated Sonnet 5.5 agent.
  - Reviewed blind by a context-isolated Fable 5.2 agent.
  - Levels scored by SAFE's calculator over the official FIRST CVSS v4.0 tables.
- **Disputed items:** the 7 disputed items were adjudicated by the owner, independently reviewed before any Stage E
  result existed. The author's and the reviewer's vectors are both preserved in the fixture.

| Item | Author / reviewer | Owner decision | Reference |
|---|---|---|---|
| kappa-10 (CWE-295) | medium / low | author | medium |
| kappa-16 (CWE-78) | medium / high | exclude: insufficient evidence of the trust-boundary crossing and its impact | — |
| lambda-07 (CWE-78) | high / critical | author | high |
| lambda-14 (CWE-307) | medium / high | exclude: exploitation prerequisites and account impact insufficiently established | — |
| lambda-15 (CWE-770) | medium / high | author | medium |
| lambda-16 (CWE-327) | low / medium | reviewer | medium |
| lambda-17 (CWE-532) | low / medium | reviewer | medium |

**Eligible references: 32** (27 agreed, 5 owner-decided); 2 excluded.

| Level | Critical | High | Medium | Low | Info |
|---|---|---|---|---|---|
| Eligible references | 6 | 10 | 15 | 1 | 0 |

**Class imbalance (limitation).**
- The set has one low reference and no informational one, so it cannot show how well SAFE separates low from medium.
- Medium (15) and high (10) dominate.
- Per-level rates on fewer than five items (low: 1) are anecdotal.
- The weakness categories have one to three items each, so the per-category results are descriptive only.

## 3. Acceptance (registered §2): independent generalization

- **Population:** set S items that are detected and reference-valid.
- **Measure:** SAFE's final severity under the registered one-to-one attribution, against the reference.

| Measure | Result |
|---|---|
| Detection | 33 of 34 items (31 of 32 eligible). Missed: `kappa-13` (medium) |
| **Exact agreement** | **22/31 (71.0 %)**, threshold ≥ 70 % |
| **Within one level** | **31/31 (100 %)**, threshold ≥ 95 % |
| Minimum sample | 31 ≥ 20 |
| **Verdict** | **MET** |
| Under-rated | 3 (`kappa-02`, `kappa-10`, `lambda-09`) |
| Over-rated | 6 (`kappa-01`, `kappa-07`, `kappa-15`, `lambda-04`, `lambda-06`, `lambda-07`) |
| **High/Critical under-rated** | **2/16 (12.5 %)**: `kappa-02` critical→high (scanner severity), `lambda-09` high→medium |
| Source of the final severity | rubric 30, scanner 1 (`kappa-02`, a deterministic finding wins at the same evidence class) |

**Margin.** The exact rate clears the threshold by one item: 21/31 (67.7 %) would not have met it.

### 3.1 Per reference level

| Reference | Exact | Within one | Under | Over |
|---|---|---|---|---|
| critical | 5/6 | 6/6 | 1 | 0 |
| high | 5/10 | 10/10 | 1 | 4 |
| medium | 11/14 | 14/14 | 1 | 2 |
| low | 1/1 | 1/1 | 0 | 0 |

### 3.2 Disagreements (all within one level)

| Item | Weakness | Reference | SAFE final (basis) | Reviewer's proposal |
|---|---|---|---|---|
| kappa-01 | CWE-89 public search SQL injection | high | critical (rubric) | high |
| kappa-02 | CWE-798 hard-coded signing key | critical | high (scanner) | — |
| kappa-07 | CWE-22 path traversal | high | critical (rubric) | high |
| kappa-10 | CWE-295 TLS verification disabled | medium | low (rubric) | medium |
| kappa-15 | CWE-89 admin listing SQL injection | medium | high (rubric) | medium |
| lambda-04 | CWE-1321 prototype pollution via merge | high | critical (rubric) | high |
| lambda-06 | CWE-1321 prototype pollution via path setter | medium | high (rubric) | medium |
| lambda-07 | CWE-78 admin command injection | high | critical (rubric) | high |
| lambda-09 | CWE-862 missing admin check on price change | high | medium (rubric) | high |

### 3.3 Classes named by the owner

| Class | Items | Exact | Notes |
|---|---|---|---|
| Authorization weaknesses (CWE-639, CWE-862) | 4 | 3/4 | IDOR 3/3; the missing role check `lambda-09` is under-rated by one level |
| Open redirect (CWE-601) | 2 | 2/2 | corpus v1 `h-redirect` also exact |
| Prototype pollution (CWE-1321) | 2 | 0/2 | both **over**-rated by one level (no under-rating) |

## 4. Reported beside the acceptance measure (never instead of it)

### 4.1 Paired comparison with the old method: the effect of the rubric is not demonstrated

On the same findings, the reviewer's unguided `proposed_severity` (the pre-ADR-0047 method; the review prompt is
unchanged) scores as well as the rubric:

| Same findings (30 AI-attributed, reference-valid) | Exact | Within one | Under | Over | High/Critical under |
|---|---|---|---|---|---|
| Proposed severity (old method) | **22/30 (73.3 %)** | 30/30 | 6 | 2 | 1/15 |
| Rubric (final; excluding the scanner item) | **22/30 (73.3 %)** | 30/30 | 2 | 6 | 1/15 |

**Interpretation (implementer's analysis, not a registered measure).**
- On set S, the rubric does not improve exact agreement. It moves the errors from under-rating to over-rating.
- The rise from set B's 16/34 to set S's 22/31 therefore comes mainly from the reference set, not from the method.
  Set S references are rubric-based, blind-reviewed and owner-adjudicated; set B references were one author's
  unreviewed levels.
- This is consistent with the root cause's finding that set B's references were noisy (a blind rubric reading agreed
  with them on 12/34).
- The registered acceptance measures SAFE's final severity, which is the rubric's. It is met.
- The paired result shows that the evidence does not establish the rubric as more accurate than the old method.
- What the rubric adds:
  - a traceable, validated CVSS v4.0 vector and rationale for every finding;
  - severity separated from confidence;
  - a bias towards over-rating instead of under-rating.

### 4.2 Reference sensitivity (all 33 detected items)

| Reference used | Exact | Within one |
|---|---|---|
| Author's levels only | 23/33 (69.7 %) | 33/33 |
| Reviewer's levels only | 24/33 (72.7 %) | 33/33 |

Excluded items (outside acceptance; listed, not scored):
- `kappa-16`: SAFE high; author medium, reviewer high.
- `lambda-14`: SAFE medium; author medium, reviewer high.

### 4.3 Regression on corpus v1 `svc-beta` (owner-reviewed severities; not independent)

| Measure | Stage D | Stage E |
|---|---|---|
| Final severity exact | 12/13 | **10/13** |
| Within one level | 13/13 | **12/13** |
| Recall (one-to-one) | 13/13 | 13/13 |
| Grounded ASVS mapping | 12/13 | **11/13** |
| Reviewer's proposed severity (same run) | — | 12/13 exact, 13/13 within one |

- **Severity differences in this run** (all are over-ratings by the rubric):
  - `h-token`: high→critical.
  - `h-compare`: low→medium.
  - `h-debug`: medium→**critical**, two levels. Debug mode enabled: the rubric's assumption that only visible
    protections exist makes a reachable interactive debugger code execution.
- **Corrected by the rubric:** `h-authz`. The proposal was critical; the rubric gives high, matching the owner's level.
- **The ASVS difference** is `h-compare` (CWE-208). Stage C missed it, Stage D got it right, Stage E missed it again.
  This is run-to-run variation on one item. Row 6 rests on the independent set B (29/30) and is not reopened (§6 of
  the assignment: no material regression of a completed criterion).
- **Within one level on the regression set is 12/13 (92.3 %).** This is below 95 %. It is not an acceptance
  population, and it is reported as a regression of severity calibration on the owner-reviewed corpus.

### 4.4 Other observations

- **AI findings not matching any set S item: 4.**
  - `svc-kappa`: 3, one of them high/critical.
  - `svc-lambda`: 1.
  - Set S has no negative ground truth, so these are not established false positives. They are not adjudicated.
- **Rubric validity:** all 50 AI findings in the three sessions received a valid rubric assessment. The `cvss` field
  stayed empty on all 50 (the rubric vector is never reported as a CVSS score of the finding). All 30 AI-attributed
  eligible items use `severity_source: rubric`.

## 5. Conclusion

- **The registered acceptance criterion for row 4 is MET:** exact 22/31 (71.0 %), within one 31/31 (100 %), n = 31,
  thresholds unchanged.
- It is met with a one-item margin, on a set with one low reference.
- The paired comparison does not show the rubric to be more accurate than the old method on this set.
- The rubric over-rates on the owner-reviewed corpus v1: 10/13 exact, one two-level over-rating.
- **Reported limitations:** these qualifications go into docs/known-limitations.md, and SAFE's final severity is still
  presented as approximate (±1 level).
