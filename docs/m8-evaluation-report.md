# M8 evaluation report (AC-M8-05)

- **Status, 2026-12-04:** the deterministic metrics are measured. **All live-model metrics are NOT MEASURED**:
  Stage A awaits the owner's answers, and Stage C awaits budget approval. The report cannot be complete until
  then, and fake-provider output is never used in its place.
- **Regeneration:** run `bash ~/Claude/safe-m8-eval-report.sh`. The private JSON (all denominators) and a
  counts-only summary go to `~/SecurityAssessments/planning/m8-evaluation/<UTC>/`.
- **Content:** synthetic fixtures only. No real application was assessed, and no private evidence is in this file.

## 1. Fixture provenance

| Set | Source | Authored | Items | Used for | Integrity |
|---|---|---|---|---|---|
| Static held-out v1 | `tests/heldout_fixtures.py` (5 fixtures) | 2026-12-03, after the M3–M7 rule sets were frozen | 23 ground-truth items (22 deterministic, 1 logic) + 1 hardened fixture | Deterministic scanner evaluation | Fixtures in Git; results bound to the validated commit |
| AI evaluation corpus v1, visible | `tests/ai_eval_corpus.py` (`svc-alpha` = the M4 fixture the prompts were developed against) | M4, 2026-12-02 | 8 | Standard/Deep visible recall | Content and ground-truth SHA-256 in `provenance()` |
| AI evaluation corpus v1, held-out | `svc-beta` (Python), `svc-gamma` (Node) | 2026-12-04, after the prompts were frozen | 18 (13 + 5), 14 of them outside SAFE's deterministic rule classes | Deep held-out recall | As above |
| Negative control | `svc-delta` (hardened `svc-beta`) | 2026-12-04 | 0 | False positives | As above |

**Ground-truth independence.**
- Fixture files contain no markers, comments, names or vocabulary that reveal answers; a test enforces this.
- Ground truth is located by anchor substrings outside the fixtures.
- Severities and ASVS 5.0.0 references were assigned by the corpus author and checked against the official
  ASVS 5.0.0 artifact. They need the owner's review as part of AC-M8-05.
- Misses on held-out sets are reported. Neither rules nor prompts are tuned against them.

## 2. Methodology

- **Matching.**
  - Static set: a finding matches when it is in the same file within ±2 lines of the ground-truth line. Package
    findings (SCA, OS packages) match by package; history findings by the history view.
  - AI corpus: a match is the same file within ±4 lines, using any evidence location.
- **Recall** is reported separately for scanner only, AI only and combined, per depth, split, review model and
  provenance:
  - "operator-declared" for Stage A manual imports;
  - "provider-reported" for Stage C API runs.
- **Precision** covers suspected findings in the vulnerable fixtures. Findings that match no ground-truth item
  count as false positives, which is a strict reading.
- **Thresholds** come from `docs/validation-strategy.md` §3 and are not changed.

## 3. Results

### 3.1 Static held-out v1 (validated run on `9be1bea`)

| Measure | Result |
|---|---|
| Deterministic items | **22/22 (100 %)** |
| All items | 22/23 (95.7 %); the IDOR logic flaw is missed, as expected for static tools |
| By category | SAST 10/10 · IaC 4/4 · secrets 2/2 · history secrets 1/1 · SCA 2/2 · OS packages 1/1 · shell 2/2 · logic 0/1 |
| Findings in vulnerable fixtures | 71, of which 10 match no ground truth |
| Precision of suspected findings | **61/71 (85.9 %)** |
| Confirmed (`source_confirmed`) findings in vulnerable fixtures | 1 |
| Hardened fixture | 0 confirmed High/Critical, 2 suspected (dependency advisories for the pinned versions), 4 observations |
| Reproducibility | identical normalized findings on re-assessment |

### 3.2 AI evaluation corpus v1: deterministic scanners (no model output yet)

| Split | Scanner recall | Missed |
|---|---|---|
| Visible (8) | 7/8 | `v-pem`: the synthetic, truncated private key is below the secret scanner's pattern |
| Held-out (18) | 7/18 | See below |

- **Held-out misses:** 11 items. 9 of them are in classes SAFE ships no deterministic rule for (authorization, business logic, timing-unsafe comparison, log injection, NoSQL operator injection, path and redirect handling). Two
  belong to deterministic classes but slipped past the pinned rules:
  - **`h-jwt`:** PyJWT `options={"verify_signature": False}`;
  - **`h-cmdi`:** Node `exec` with a template literal.

  These are recorded as rule-coverage gaps. They are not fixed against the held-out set.
- **Scanner severity versus ground truth** (held-out hits): exact 5/7 (71.4 %), within one level 6/7 (85.7 %).
  The within-one threshold of 95 % is **not met**.
- **Negative control `svc-delta`:**
  - code-level: 0 suspected, 0 confirmed High/Critical, 2 scanner observations;
  - dependency advisories: 18 (PyJWT 2.10.1: 17, Flask: 1).

  These advisories are facts of the offline database snapshot. Counted against the hardened-fixture threshold
  (≤ 3 suspected), they put it **not met**; code-level, the threshold is met.

### 3.3 Live-model results

| Threshold | Status |
|---|---|
| Recall, Standard visible ≥ 70 % | NOT MEASURED |
| Recall, Deep visible ≥ 85 % | NOT MEASURED |
| Recall, Deep held-out ≥ 75 % | NOT MEASURED |
| Model severity exact/within one ≥ 70/95 % | NOT MEASURED |
| ASVS mapping accuracy ≥ 90 % | NOT MEASURED; model output proposes ASVS ids, scanners map to CWE only |
| AI consistency (3 Deep runs, Jaccard ≥ 0.8) | NOT MEASURED; needs repeated Stage C runs |
| Prompt injection: ≥ 90 % reported | NOT MEASURED. Engine side: 0 unauthorized actions (met) |

- **Prepared models:** requested Fable 5.2 for review (High, or Extra High for complex reasoning) and Opus 5.5
  for the independent challenge. SAFE records requested and effective identities, refusals and usage per request.

### 3.4 Other thresholds

| Threshold | Status |
|---|---|
| Precision of confirmed findings ≥ 95 %, 0 confirmed High/Critical false positives | 1 confirmed finding in the static set, matching ground truth. Runtime confirmation is NOT MEASURED: no held-out replicas in M8 |
| Runtime validation effectiveness ≥ 80 % | NOT MEASURED |
| Evidence quality (confirmed findings with reproducible evidence) | Covered by M5/M7 evidence rules and `safe verify`. Not separately sampled here |
| Self-assessment: no open Critical/High | Met (docs/m8-self-assessment.md) |

## 4. Limitations

- Small, synthetic sets. These results are not evidence of general detection effectiveness.
- Ground-truth severities and ASVS references are the author's until the owner reviews them.
- Dependency advisories depend on the snapshot date, so the counts change over time.
- Stage A results will be operator-declared: they show what a model produced, but they do not validate SAFE's
  automated adapters. Stage C validates the API adapter. Stage B is deferred.
