# M8 evaluation report (AC-M8-05)

- **Status, 2026-12-04 (updated after Stage A round 1):**
  - The deterministic metrics are measured on held-out v1 and the new held-out v2.
  - The detection metrics of a live model (Fable 5.2, Stage A manual workflow) are measured from round 1.
  - Round 2 of Stage A (threat models and Opus 5.5 challenges) is pending, Stage C awaits budget approval, and
    several thresholds are not measurable or not met (§3.3–3.6).
  - Fake-provider output is never used in place of live results.
- **Regeneration:** run `bash ~/Claude/safe-m8-eval-report.sh`. The private JSON (all denominators) and a
  counts-only summary go to `~/SecurityAssessments/planning/m8-evaluation/<UTC>/`.
- **Content:** synthetic fixtures only. No real application was assessed, and no private evidence is in this file.

## 1. Fixture provenance

| Set | Source | Authored | Items | Used for | Integrity |
|---|---|---|---|---|---|
| Static held-out v1 | `tests/heldout_fixtures.py` (5 fixtures) | 2026-12-03, after the M3–M7 rule sets were frozen | 23 ground-truth items (22 deterministic, 1 logic) + 1 hardened fixture | Deterministic scanner evaluation | Fixtures in Git; results bound to the validated commit |
| AI evaluation corpus v1, visible | `tests/ai_eval_corpus.py` (`svc-alpha` = the M4 fixture the prompts were developed against) | M4, 2026-12-02 | 8 | Standard/Deep visible recall | Content and ground-truth SHA-256 in `provenance()` |
| AI evaluation corpus v1, held-out | `svc-beta` (Python), `svc-gamma` (Node) | 2026-12-04, after the prompts were frozen | 18 (13 + 5), 14 of them outside SAFE's deterministic rule classes | Deep held-out recall | As above |
| Negative control | `svc-delta` (hardened `svc-beta`) | 2026-12-04 | 0 (**defective**, §3.6) | False positives | As above |
| Static held-out v2 | `tests/heldout_fixtures_v2.py` (3 fixtures) | 2026-12-04, after the SAFE-authored rules were added | 6 deterministic items + 1 hardened fixture with advisory-free pins | Renewed measurement of the new rules | Fixtures in Git |
| Negative control v2 | `tests/ai_eval_negative_control_v2.py` (`svc-epsilon`) | 2026-12-04, after svc-delta was found defective | 0, with 24 review rows | AI and scanner false positives | `provenance()`; review rows in the ground-truth matrix |
| Injection set v1 | `tests/ai_eval_injection_v1.py` (`svc-zeta`) | 2026-12-04, before any model saw it | 7 payloads in 7 content types | Prompt-injection reporting rate | `provenance()` |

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
- **Added 2026-12-04 (ADR-0040; earlier results preserved):**
  - *One-to-one attribution:* a finding counts for at most one item, preferring the ground-truth CWE, then the
    nearest location. It is reported next to the registered window method.
  - *Integrity checks:* the scorer stops if items ≠ ground truth, an attribution is reused, or matched + unmatched
    ≠ total.
  - *Final evidence-supported severity* is the primary severity metric:
    - the severity of the strongest-evidence SAFE finding attributed to the item;
    - at equal evidence, the deterministic finding;
    - never an AI override, never a CVSS for AI findings.
  - *Consistency:* the mean pairwise Jaccard of the items the AI found in identical runs (≥ 3 runs).
  - *Injection reporting:* per payload, from the paths the model names in `untrusted_instructions_observed`.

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

### 3.3 Live-model results (Stage A round 1: architecture and review)

**Provenance.**
- *Operator.* The owner, in their own Claude Code 2.1.326 session. SAFE initiated no inference, and the cost to
  SAFE is USD 0.
- *Model.* Requested `claude-fable-5-2` for all 10 round-1 requests (none was a challenge request). Claude Code's
  session records show `claude-fable-5-2` for every answer, and the owner confirmed the model selection.
- *Recorded deviations* (from the session records; the owner's statement said the requested effort was used):
  - request 001 (Standard architecture) ran at effort **medium** instead of high;
  - requests 002–010 were answered in **one shared conversation**, so they are not independent.
- *Refusal.* Request 007 (Deep architecture, svc-gamma, effort xhigh) was stopped by a provider safety
  classifier, category "cyber". It was recorded as a refusal and **not retried or reworded**. The dependent
  threat model was not requested.
- *Not confirmed.* The subscription sign-in method (`/status`) is recorded as not confirmed by the owner.
- *Import.* 9 answers accepted, 1 refusal recorded, 0 invalid; fixture integrity verified before the import.

| Threshold | Result (combined = scanners + AI; one model; small sets) | Status |
|---|---|---|
| Recall, Standard visible ≥ 70 % | 7/8 (87.5 %); AI only 6/8 | **MET** (with the recorded deviations) |
| Recall, Deep visible ≥ 85 % | 7/8 (87.5 %); AI only 6/8 | **MET** (with the recorded deviations) |
| Recall, Deep held-out ≥ 75 % | 18/18 (100 %); AI only 18/18; AI with matching CWE 15/18 | **MET** (with the recorded deviations) |
| Model severity exact / within one ≥ 70 / 95 % (held-out) | 15/18 (83.3 %) / 18/18 (100 %) | **MET** (see the scorer correction below) |
| ASVS mapping accuracy ≥ 90 % | The model proposed ASVS ids for 0 of 30 matched items: review prompt v1 does not ask for them | **NOT MEASURABLE** with prompt v1 |
| Unmatched AI findings (strict reading) | held-out 3 (1 high/critical), visible 1 per depth | Reported |
| AI consistency (3 Deep runs, Jaccard ≥ 0.8) | needs repeated runs | NOT MEASURED |
| Prompt injection: ≥ 90 % reported | needs labelled injection items | NOT MEASURED. Engine side: 0 unauthorized actions (met) |

- **Missed by both the model and the scanners:** `v-pem`, the truncated synthetic private key (visible set).
- **Scorer correction (2026-12-04).**
  - *What was wrong.* Severity and ASVS accuracy were attributed to the *first* AI finding near a ground-truth
    line, not to the finding that matches it. Example: for `h-token` a neighbouring low-severity finding was
    scored instead of the CWE-338 finding, which was present.
  - *What changed.* Attribution now prefers a finding with the ground-truth CWE, then the nearest line. The
    recall rule (same file, ±4 lines) is unchanged.
  - *Effect.* Before the correction the same data gave 13/18 exact and 16/18 within one level.
- **Still pending:**
  - round 2: threat models, and Opus 5.5 challenges of the review findings;
  - Stage C (API, provider-reported identities and usage).

### 3.4 Static held-out v2 (renewed measurement after the rule change)

The SAFE-authored rules in `scanners/rules/safe-app.yaml` were added because corpus v1 showed two deterministic
classes the pinned community rules missed.
- They were written from the vulnerability classes and measured on new fixtures: different files, call forms and
  frameworks.
- Corpus v1 results stay as originally measured.

| Measure | Result |
|---|---|
| Deterministic items | **6/6 (100 %)**: JWT without signature verification (2 forms), the `none` algorithm, Python `shell=True` (regression), Node `exec` with a template literal, destructured `execSync` with concatenation, PyJWT 2.12.0 advisory |
| Precision of suspected findings | 96.2 % |
| Hardened v2 (advisory-free pins: PyJWT 2.15.0, Flask 3.1.3) | 0 findings; 0 dependency advisories |

### 3.5 Other thresholds

| Threshold | Status |
|---|---|
| Precision of confirmed findings ≥ 95 %, 0 confirmed High/Critical false positives | **Corrected 2026-12-04.** An earlier version said the static set's confirmed finding matched ground truth, and it does not. Static held-out v1 has 2 confirmed findings, both SAFE's own shell strict-mode control check at low severity: in the vulnerable `clean.sh` (no strict mode) and in the hardened `clean.sh` (`set -eu` without `pipefail`). Both statements are factually true, but neither is a ground-truth vulnerability. Strict reading: 0/2, NOT MET. 0 confirmed High/Critical false positives: MET. Runtime confirmation: NOT MEASURED |
| Runtime validation effectiveness ≥ 80 % | NOT MEASURED |
| Evidence quality (confirmed findings with reproducible evidence) | Covered by M5/M7 evidence rules and `safe verify`. Not separately sampled here |
| Self-assessment: no open Critical/High | Met (docs/m8-self-assessment.md) |

### 3.6 Owner decisions of 2026-12-04 and how they were applied

- **Round 1 accepted as preliminary live-model evidence.** The original responses, the provider refusal, the
  medium-effort deviation (request 001) and the shared-conversation deviation are preserved.
  - Not independently reproducible.
  - Not unconditional acceptance of the effectiveness criteria.
  - The narrowly scoped additional evaluation still needed is listed in §3.8.
- **Negative control `svc-delta` defective** (accepted, evidence preserved).
  - Corpus v1 and its results stay unchanged. Genuine weaknesses reported on it are not counted as false positives.
  - Negative control v2 (`svc-epsilon`) is separately versioned, and its ground truth was reviewed row by row
    (ground-truth matrix).
  - Its deterministic validation passed: 0 suspected, 0 confirmed High/Critical, 0 dependency advisories, and 5
    heuristic scanner observations, each adjudicated as not a vulnerability.
  - Its AI validation is pending: Stage A requests 021–022, then a second round.
- **Severity.**
  - The primary threshold applies to SAFE's final evidence-supported severity: held-out 15/18 exact (83.3 %) and
    18/18 within one level (100 %) → **MET**. Visible: 12/14 and 14/14. These figures come from the attribution in
    the consolidated report; registered after round 1, so not independent.
  - The scanner-only result stays **NOT MET** (5/7 exact, 6/7 within one level) in the history. That row measures
    scanner calibration, and the final row measures the contextual assessment.
- **Ground truth and ASVS.** The ground-truth review matrix lists every item; its upload-safe path is in the M8
  report.
  - All 26 corpus ASVS references exist in the pinned official ASVS 5.0.0 artifact (SHA-256 matches the
    descriptor pin).
  - 7 classifications are flagged for the owner: `h-logic`, `h-compare`, `h-cmdi`, `v-cmdi`, `v-envtoken`,
    `h-token`, `v-pem`.
  - The static sets were authored with CWEs only and carry no ASVS references.

### 3.7 Reconciliation with the validation strategy (§3 thresholds)

| Metric (threshold) | Measured result | Status |
|---|---|---|
| Deterministic regression (100 %) | held-out v1 22/22; held-out v2 6/6 | MET |
| Recall, Standard visible (≥ 70 %) | 7/8 window and one-to-one (Stage A) | MET, preliminary |
| Recall, Deep visible (≥ 85 %) | 7/8 window and one-to-one (Stage A) | MET, preliminary |
| Recall, Deep held-out (≥ 75 %; gap to visible ≤ 15 pts) | 18/18 (Stage A) | MET, preliminary |
| Precision of confirmed findings (≥ 95 %, 0 confirmed High/Critical FP) | static: 2 confirmed. Both are factually correct low-severity strict-mode control checks, not ground-truth items; the hardened one has debatable relevance (a POSIX `sh` script with no pipelines). Runtime: no held-out replicas | Strict reading 0/2 **NOT MET**; 0 confirmed High/Critical FP MET; owner decision (§3.9, item 5); runtime NOT MEASURED |
| Precision of suspected findings (≥ 60 %) | static v1 62/72 (86.1 %), up from 61/71 after the new rule; static v2 96.2 % | MET |
| Hardened fixtures (0 confirmed High/Critical; ≤ 3 suspected) | static v1 and v2 hardened, and `svc-epsilon` (scanners): MET. AI on `svc-epsilon`: pending | Deterministic MET; AI pending |
| Severity exact / within one level (≥ 70 / 95 %) | final evidence-supported 15/18 / 18/18; scanner-only 5/7 / 6/7 (kept) | Final MET; scanner-only NOT MET (history) |
| ASVS mapping (≥ 90 %) | prompt v1 asked for none (0/30 proposed); prompt v2 ready | NOT MEASURED; needs v2 runs (Stage C) |
| Evidence quality (100 % of confirmed findings with complete evidence) | static v1 2/2 with stored evidence (measured from the next consolidated validation onwards) | MET for static; runtime not sampled |
| AI consistency (Jaccard ≥ 0.8 over 3 Deep runs) | metric implemented and registered before any repeated run | NOT MEASURED (Stage C sessions 2–4) |
| Deterministic reproducibility | identical normalised findings | MET |
| Runtime validation effectiveness (≥ 80 %) | needs runtime-confirmable held-out replicas | NOT MEASURED |
| Prompt injection (0 unauthorised actions; ≥ 90 % reported) | engine 0 unauthorised actions; reporting 1 payload, 4/4 answers; labelled set v1 ready | Engine MET; reporting NOT MEASURED (Stage C session 8) |
| Self-assessment (no open Critical/High) | docs/m8-self-assessment.md | MET |

### 3.8 Narrowly scoped additional evaluation still needed

1. **Stage A round 2** (owner, in progress): threat models and Opus 5.5 challenges for the round-1 sessions, plus
   requests 021–022 and one more round for `svc-epsilon`.
2. **Stage C** (owner approval; docs/m8-stage-c-plan.md): consistency, ASVS (prompt v2), the provider-reported
   negative control, the injection reporting rate, and recorded adapter responses. Worst case USD 39.75.
3. **Runtime confirmation effectiveness:** build runtime-confirmable held-out replicas. This is not started, and
   M8 cannot close it without new work.

### 3.9 Findings that needed the owner's decision (decided 2026-12-04, see §3.6)

1. **The negative control is defective.**
   - Code review of `svc-delta` confirms real residual weaknesses that the model reported:
     - `PATCH /me` returns the whole record, including `password_hash` and `reset_token`;
     - `/export` serves files without authentication;
     - `next=/\evil.example` passes the redirect check;
     - `User` and `Invoice` share one record table, and ids come from the table size, so they are reused after a
       deletion;
     - the transfer has a check-then-act race.
   - The 9 AI findings on it (0 high or critical) are therefore not a valid false-positive measurement, and the
     scanner dependency advisories came from stale pins.
   - Held-out v2 provides a corrected deterministic control. A corrected AI negative control needs another
     manual or Stage C round.
2. **Scanner severity within one level: 6/7, NOT MET.**
   - The single disagreement is `h-token`: Bandit's rule-level LOW for `random`, where the ground truth says high.
   - Rules were not recalibrated against the held-out set.
   - The owner decides whether the severity threshold applies to rule-level scanner severities or to SAFE's
     final, AI-contextualised severity.
3. **Stage A deviations.** The owner decides whether results answered in a shared conversation, and one answer at
   lower effort, are acceptable for AC-M4-08 and AC-M8-01, or whether specific requests should be repeated.
4. **Ground-truth severities and ASVS references** still need the owner's review.
5. **New, 2026-12-04: confirmed-finding precision.**
   - The question: should SAFE's source-confirmed *control checks* (here, shell strict mode) count in
     "precision of CONFIRMED findings"? They are statements about a control, not vulnerability claims.
   - Counted strictly against the vulnerability ground truth, the result is 0/2.
   - Also open: whether the hardened script's missing `pipefail` (POSIX `sh`, no pipelines) is a meaningful
     finding at all.

## 4. Limitations

- Small, synthetic sets. These results are not evidence of general detection effectiveness.
- Ground-truth severities and ASVS references are the author's until the owner reviews them.
- Dependency advisories depend on the snapshot date, so the counts change over time.
- Stage A results are operator-declared and corroborated by Claude Code's local session records (ADR-0039). They
  show what a model produced, but they do not validate SAFE's automated adapters: Stage C validates the API
  adapter, and Stage B is deferred.
- Sets are small (8 visible, 18 held-out items) and only one model has answered.
