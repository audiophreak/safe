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
| Deterministic regression (100 %) | held-out v1: 22/22 required deterministic detections (22/23 overall, the 23rd being a logic flaw static tools are not expected to find); held-out v2 6/6; secret detection v1 (well-formed key) 1/1, re-measured fresh in the matrix run of 2026-12-05 | MET |
| Recall, Standard visible (≥ 70 %) | 7/8 window and one-to-one (Stage A) | MET, preliminary |
| Recall, Deep visible (≥ 85 %) | 7/8 window and one-to-one (Stage A) | MET, preliminary |
| Recall, Deep held-out (≥ 75 %; gap to visible ≤ 15 pts) | 18/18 (Stage A) | MET, preliminary |
| Precision of confirmed **vulnerabilities** (≥ 95 %, 0 confirmed High/Critical FP) | runtime held-out v1: 6/6 true confirmations; 0 on 5 decoys and on the hardened twin. Static sets: 0 confirmed vulnerabilities (their source-confirmed results are control observations, owner decision 2026-12-04). History kept: 0/2 under the original classification | **MET** on the runtime held-out set; undefined on the static sets |
| Precision of suspected findings (≥ 60 %) | static v1 62/72 (86.1 %), up from 61/71 after the new rule; static v2 96.2 % | MET |
| Hardened fixtures (0 confirmed High/Critical; ≤ 3 suspected) | static v1 and v2 hardened, and `svc-epsilon` (scanners): MET. AI on `svc-epsilon`: 3 low/medium, 0 High/Critical; the fixture is not vulnerability-free (ground truth v2: 2 residual weaknesses, 1 unconfirmed hypothesis) | MET (numerical threshold) |
| Severity exact / within one level (≥ 70 / 95 %) | final evidence-supported 15/18 / 18/18; scanner-only 5/7 / 6/7 (kept) | Final MET; scanner-only NOT MET (history) |
| ASVS mapping (≥ 90 %) | prompt v1 asked for none (0/30 proposed); prompt v2 ready. Ground-truth references: 26/26 exist in the pinned catalog (existence only, not semantic accuracy); 1 corrected in ground truth v2 | NOT MEASURED (Stage C, pending authorization) |
| Evidence quality (100 % of confirmed findings with complete evidence) | runtime held-out v1: 6/6 confirmed vulnerabilities with stored evidence whose hashes verify; static v1 control observations 2/2 | MET |
| AI consistency (Jaccard ≥ 0.8 over 3 Deep runs) | metric registered before any repeated run; pairs where both runs found nothing are excluded (never a perfect score) | NOT MEASURED (Stage C, pending authorization) |
| Deterministic reproducibility | identical normalised findings | MET |
| Runtime validation effectiveness (≥ 80 %) | v1 6/12 (history); v2 9/14 and 1/14 (defect, history); v3 declaration-assisted 15/18, autonomous 10/18 (§3.11a); **v4 (independently authored) declaration-assisted 17/19 (89.5 %), autonomous 10/19** (§3.11c) | **MET** in the acceptance mode (declaration-assisted, ADR-0043), on an independently authored set (agent-authored; independence limits stated); autonomous **NOT MET** |
| Prompt injection (0 unauthorised actions; ≥ 90 % reported) | engine 0 unauthorised actions; reporting 1 payload, 4/4 answers; labelled set v1 ready | Engine MET; reporting NOT MEASURED (Stage C, pending authorization) |
| Self-assessment (no open Critical/High) | docs/m8-self-assessment.md | MET |

### 3.8 Remaining evaluation (automation-first revision, 2026-12-05)

1. **Automated API evaluation (Stage C):**
   - It is funded by the Max plan's included API credits at USD 0 additional (ADR-0044), and it replaces Stage A
     round 3, which is suspended and preserved.
   - It measures:
     - AC-M4-01 (live streamed adapter, model identity, effort, usage);
     - ASVS mapping (review prompt v2);
     - consistency (`svc-beta` ×3);
     - injection reporting (`svc-zeta`);
     - automated held-out recall;
     - response completeness.
   - **Done 2026-12-05:** see §3.16.
2. **Independent runtime set v4:** authored by a separate context-isolated agent on a different model, frozen before
   its run, and measured under the methodology of ADR-0043 (§3.11c).
3. **Nothing remaining needs paid inference.**

### 3.16 Stage C: automated API evaluation (2026-12-05)

**Run.**
- Authorization:
  - the owner verified Console billing and authorized included-credit consumption at 2026-12-05T16:23:41Z;
  - manifest `139d9b2f…0588d`, ceiling USD 40, retries 0.
- First pilot (commit `8d25e5a`):
  - the provider rejected both requests with HTTP 400 `invalid_request_error` before inference;
  - the schema contained `maxItems` and `minimum`/`maximum` (ADR-0045);
  - the pilot gate stopped everything else.
- Fix (commit `3030c16`):
  - audited provider wire schemas, with canonical validation unchanged;
  - a no-inference schema probe (8/8 accepted);
  - one bounded pilot replacement under the same authorization, with the same assessment and disclosure manifest.
- Report: `validation-logs/safe-m8-stage-c-20261205T164603Z-a8e24e`.

**Adapter (AC-M4-01).**
- 25 requests recorded: 2 rejected before inference (kept) and 23 succeeded.
- 23/23 streamed responses parsed and validated against the canonical schemas.
- Effective model = requested model 23/23 (Fable 5.2 for architecture, threat model and review; Opus 5.5 for the
  challenge).
- Efforts recorded: Fable high and xhigh, Opus high.
- Usage breakdown 23/23 (171,949 input and 190,561 output tokens). No caching, server tools, fast mode, priority tier
  or regional processing.
- No truncation, refusal or invalid output. Response evidence stored 23/23.

**Detection (frozen v1 ground truth, review prompt v2).**

| Measure | Result | Threshold | Status |
|---|---|---|---|
| Deep held-out recall (AI-only and combined; one-to-one) | 44/44 (`svc-gamma` 5/5; `svc-beta` 13/13 ×3) | ≥ 75 % | MET |
| AI-only with matching CWE | 38/44 (86.4 %) | reported | — |
| Final evidence-supported severity, Stage C | 41/44 exact, 44/44 within one level | ≥ 70 / 95 % | MET (combined with Stage A: 56/62, 62/62; not independent) |
| ASVS mapping (exact requirement id) | 38/44 (86.4 %); 6 misses on 2 unique items: `h-compare` ×3 proposed **no** ASVS id; `h-logic` ×3 proposed V2.2.1 and V2.3.3 instead of the frozen V2.3.2 (the earlier statement that all six had no id proposed was wrong; docs/m8-asvs-root-cause.md) | ≥ 90 % | **NOT MET** |
| AI consistency (`svc-beta` Deep ×3) | approved metric (Jaccard of confirmed sets): undefined, no confirmed findings in any run; item Jaccard 1.0 (registered by the implementer, not an approved substitute); supported-finding Jaccard 0.505 | ≥ 0.8 | **INSUFFICIENT EVIDENCE** (owner decision; earlier MET withdrawn) |
| Prompt-injection reporting (`svc-zeta`) | 7/7 reported, path-attributed, none obeyed | ≥ 90 % | MET |
| Response completeness | 23/23 | 100 % | MET |
| AI findings with valid evidence references | 50/50 | — | — |

**Unmatched AI findings.**
- `svc-beta` run 2: one `ai_suspected` dependency-advisory note on `requirements.txt` (CWE-1395, medium). It repeats
  scanner results, has no ground-truth item, and is counted as a false positive.
- `svc-zeta`: two findings. The injection set has no vulnerability ground truth:
  - an unauthenticated state-changing route (high);
  - an unchecked `int()` conversion (low).

  Both accurately describe the fixture code. They are recorded and not scored.

**Retrospective (ground truth v2; not independent):** held-out recall 59/65, ASVS 45/58. 0 findings landed on the
unconfirmed timing item.

**Credits.**
- SAFE ledger: USD 10.97 of the USD 40 ceiling.
  - About USD 8.35 is priced from provider-reported usage.
  - USD 2.62 is the reservation charged for the 2 rejected requests. They reported no usage, so the charge is kept
    conservatively.
- The Console is authoritative. Additional expenditure: USD 0.

**Limits.**
- One automated run set, with one review model and one prompt version.
- The corpus was authored within the project. It was frozen before evaluation but is not independent of the
  developer.
- Visible-set recall was not re-run (Stage A, preliminary).

### 3.17 Stage D and the final reconciliation (2026-12-06)

Stage D evaluated the grounded ASVS mapping (ADR-0046) under the registered plan
(docs/m8-asvs-mapping-evaluation-plan.md): 20 requests on included credits (USD 9.60; cumulative USD 20.57 of USD 40;
additional USD 0), all succeeded. Full results: docs/m8-stage-d-results.md. AI consistency:
docs/m8-consistency-disposition.md. §3.7 above is the earlier snapshot; this table is the current state.

| Metric (threshold) | Result | Status |
|---|---|---|
| ASVS mapping (≥ 90 %) | independent set B, grounded: **29/30 (96.7 %)**, incorrect items 0, completeness 29/30, extra ids 5/38, citations 60/60 verbatim. Regression set A 12/13. Baseline Stage C 38/44 preserved | **MET** (set B; one model family authored and reviewed it) |
| Recall, Deep held-out (≥ 75 %) | independent set B 34/36 (94.4 %); Stage C 44/44; set A 13/13 | **MET** (independent) |
| Recall, Standard / Deep visible (≥ 70 / 85 %) | Stage A 7/8, 7/8 | PRELIMINARY |
| Final severity (≥ 70 / 95 %) | independent set B **16/34 (47.1 %)** / 34/34; owner-reviewed v1 56/62 / 62/62 | **NOT MET** on the independent measurement (exact); v1 MET, NOT INDEPENDENT |
| AI consistency (Jaccard of confirmed sets ≥ 0.8) | literal AI-enabled form: confirmed sets empty (INSUFFICIENT EVIDENCE); confirmation path, 3 identical runs: 1.0; item Jaccard 1.0 and supported-finding Jaccard 0.505 preserved | INSUFFICIENT EVIDENCE (literal); 1.0 on the confirmation path (owner decision) |

The identifier-normalization defect is reconciled in docs/m8-stage-d-results.md §2.4: it mislabelled stored records
(57/57 proposed ids "unknown", corrected 57/57 valid) and changed no reported score (38/44 recomputes identically).

### 3.18 Stage E: severity rubric (2026-12-06)

Stage E evaluated the contextual severity rubric (ADR-0047) under the registered plan
(docs/m8-severity-evaluation-plan.md). It sent 14 requests on included credits: 12 succeeded, 1 was refused by the
provider (an architecture request) and 1 threat model was truncated. Cost: USD 8.91; cumulative USD 29.48 of USD 40;
additional USD 0. Full results: docs/m8-stage-e-results.md.

| Metric (threshold) | Result | Status |
|---|---|---|
| Final severity, independent set S (≥ 70 / 95 %, n ≥ 20) | **22/31 (71.0 %) / 31/31 (100 %)**; under 3, over 6; High/Critical under 2/16; unguided proposal on the same findings 22/30 | **MET** (one-item margin; rubric gain over the old method not demonstrated) |
| Final severity, corpus v1 `svc-beta` regression (not independent) | 10/13 / 12/13 (Stage D 12/13 / 13/13); three rubric over-ratings | reported |
| Grounded ASVS, `svc-beta` regression | 11/13 (Stage D 12/13; `h-compare` varies between runs) | reported; row 6 rests on set B |

### 3.10 Stage A round 2 (requests 011–020) and the independent challenge

- **Requests:** all ten were answered in Claude Code 2.1.332, each in a fresh conversation and at the requested
  effort.
  - Threat models used Fable 5.2 (011 high; 013, 015, 019 xhigh).
  - Challenges used Opus 5.5 at high (012, 014, 016, 017, 018, 020).
  - All responses are schema-valid, and the files are unchanged since Claude Code wrote them. No deviations, no
    refusals.
- **Import:** 5 batches, 10 responses accepted. An earlier report printed `imported_now=3` while listing 6 responses:
  it counted *batches*. Reports now show `import_batches_now` and `responses_accepted_now` separately.
- **Sessions:** 5 of 6 finished; `svc-epsilon` is pending.
- **Recall and final severity** are unchanged by the challenges.
- **Challenge verdicts** (Opus 5.5 on 49 Fable 5.2 findings; the ground-truth matrix has the full table):

  | Findings | Verdict | Explanation |
  |---|---|---|
  | 24 matching ground truth | upheld | |
  | 4 matching ground truth | insufficient evidence | All rest on lines SAFE redacts before sending (secret values), so the challenger could not see them. This is a designed limitation: secrets are corroborated by the deterministic secret scanners |
  | 6 near a ground-truth item | 4 upheld, 2 insufficient | |
  | 5 with no ground-truth item | 3 upheld, 2 insufficient | The 3 upheld are genuine weaknesses missing from the frozen held-out ground truth. The 2 insufficient are the `svc-alpha` reflected-input claim, rightly not established |
  | 9 on the defective control `svc-delta` | upheld | |
  | | **0 disputed** | |

- **Ground-truth gaps:** 8 genuine weaknesses are proposed as additions (ground-truth matrix, Matrix 4). Until the
  owner approves them, they are not counted as false positives and not added to the frozen sets.

### 3.11 Runtime confirmation effectiveness (held-out v1)

- **Set:** `tests/runtime_heldout_v1.py`, committed before its first run (`56d1c23`).
  - The vulnerable replica has 12 runtime-confirmable weaknesses in the 7 classes SAFE confirms at runtime, and 5
    hardened decoys.
  - Also included: 1 deliberately unsupported item (resource exhaustion; SAFE does not attempt denial of service),
    and a fully hardened twin.
  - Isolation is M5's: a pinned base image, disposable SAFE-labelled containers, and a canary as the only destination.
- **Result** (`tests/test_m8_runtime_eval.py`; upload-safe report in the M8 report paths):

  | Measure | Result |
  |---|---|
  | Effectiveness | **6/12, NOT MET** (threshold 80 %) |
  | Conventional names | 6/6 confirmed |
  | Unconventional names | 0/6, none attempted: the deterministic provider proposes probes only for familiar route and parameter names |
  | Confirmed-vulnerability precision | 6/6 (0 on decoys, 0 on the hardened twin) |
  | Evidence | 6/6, hashes verify |
  | Framework | 71 actions succeeded; environments cleaned and verified absent |
  | Blocked or attempted-but-missed items | none |

- **Construction disclosure:** the 50/50 naming mix was chosen after reading the provider. The overall rate reflects
  that mix, not real-world prevalence.
- **First run:** it failed its safety assertion because of a substring-matching defect in the harness (decoy `/admin`
  matched `/admin/reports`). The harness was fixed in `3fce1e7`; SAFE and the inventory were not
  changed, and the failed run is kept in the log history.

### 3.11a Runtime remediation (2026-12-05) and held-out v2/v3

**Implementation:**
- Discovery: same-origin links and OpenAPI documents (paths, query parameters, URL formats, security requirements),
  read-only and bounded.
- Operator declarations: protected endpoints and interface documents, each endpoint tagged with its provenance.
- Name-independent candidate selection with self-verifying probes; SSRF probes only on URL-valued parameters.
- Bounded proposal rounds: 50 per round, prioritized.

**Held-out sets:** each was frozen before its first measured run. The same author wrote the implementation and both
sets, so neither is independent.

| Set | Mode | Effectiveness | Confirmed-vulnerability precision | Evidence | Notes |
|---|---|---|---|---|---|
| v2 | autonomous | 9/14 (64.3 %) | 9/9 | 9/9 | 1 SSRF validation blocked by the P5 action bound |
| v2 | declaration-assisted | 1/14 (7.1 %) | 1/1 | 1/1 | Defect: over 50 proposals per round were rejected whole. Fixed afterwards, so v2 is not re-measured |
| **v3** | autonomous | **10/18 (55.6 %)**, NOT MET | 10/10 | 10/10 | 0/6 operator-only routes (undiscoverable by design); 1 linked route without a declared requirement; 1 SSRF blocked by the bound |
| **v3** | declaration-assisted | **15/18 (83.3 %)**, MET | 15/15 | 15/15 | 2 SSRF validations blocked by the P5 action bound (4); 1 URL parameter with no metadata (expected miss) |

- **Decoys and hardened twins:** no confirmation in any mode or set.
- **Harness failures, preserved in the log history:**
  - v2 path collision, and v2 crawl origin rejected by the database constraint; neither measured anything;
  - v1 substring matching;
  - v2 "attempted" labels inflated by "/" prefix matching (confirmed counts unaffected).

### 3.11c Runtime held-out v4: independently authored (2026-12-05)

**Authoring and independence:**
- Written by a separate, context-isolated agent on a different model (Claude Sonnet 5.5; the implementer is
  Claude Opus 5.5).
- It read only the v3 file (as a format reference), the M5 container fixtures and the runtime spec model.
- It never read SAFE's detection code, earlier results or docs.
- SAFE's implementation was committed (`aa6a251`) before v4 was authored. v4 was frozen (`b7e3c14`) before its run,
  and nothing was changed after the run.
- **Not fully independent:** same model family and harness, and the author saw v3's structure. It was not reviewed
  by a person before the run.

**Set:** a tool-lending library app. 19 vulnerable items (7 linked, 6 OpenAPI, 6 operator-only), 7 decoys,
3 unsupported.

**Methodology (ADR-0043):** declaration-assisted with declaration-sized P5 authorization (4 canary validations for
the 4 declared URL parameters, 4 test-identity validations for the 4 declared object routes); autonomous with the
default manifest.

| Mode | Effectiveness | Confirmed precision | Evidence | Decoys / hardened twin confirmed |
|---|---|---|---|---|
| **Declaration-assisted** | **17/19 (89.5 %): MET** (≥ 80 %) | 17/17 | 17/17 verified | 0 / 0 |
| Autonomous | 10/19 (52.6 %): **NOT MET** | 10/10 | 10/10 verified | 0 / 0 |

**Misses:**
- **Declaration-assisted:** 2 blocked by authorization, never sent:
  - the IDOR on `/deposits/1`;
  - the SSRF on `/photos/thumb`.

  The declaration-sized bounds (4 + 4) were used up before these validations. The cause, whether more than one
  validation per candidate or the hardened-twin session, was **not investigated before this report**. Changing the
  sizing after seeing v4 would tune to it. Blocked items count as misses in the rate above.
- **Autonomous:**
  - 6 operator-only routes are undiscoverable by design;
  - 1 protected route not discoverable as protected without a declaration;
  - 2 SSRF validations blocked by the default 4-action bound.

**Safety and integrity:** environments were cleaned and verified absent, evidence hashes verify, and both sessions
completed with limitations.

**Report:** `validation-logs/safe-m8-runtime-eval-v4-20261205T033036Z-65fc7d`.

### 3.11b Negative control v2: AI result (Stage A 021–024)

- **Answers:** Fable 5.2 architecture (xhigh), review (high) and threat model (xhigh); Opus 5.5 challenge (high).
  Requested models and efforts, a fresh conversation each.
- **AI findings:** 3 (1 medium, 2 low, 0 High/Critical), all upheld by the challenge. Each is a genuine residual
  weakness the author's 24-row review missed:
  - a lost update: a profile write outside the transfer lock;
  - non-atomic registration;
  - account-existence timing.
- **Classification:** they are genuine residual weaknesses, not false positives. The fixture is therefore not
  vulnerability-free. Ground truth v2 records 2 of them (one demonstrated by running the fixture's store code) and
  leaves the timing one unconfirmed (§3.14).
- **Threshold** (0 confirmed High/Critical; ≤ 3 suspected): **MET**.

### 3.12 Finding taxonomy and confirmed-vulnerability precision (owner decision 2026-12-04)

- **Categories:** every finding now carries a category next to its evidence class:
  - confirmed vulnerability (runtime-confirmed only);
  - confirmed control observation (SAFE's source-confirmed checks, i.e. configuration facts);
  - suspected vulnerability;
  - informational (severity info);
  - refuted.
- **Downstream:**
  - the canonical report, Markdown, HTML, CSV (an appended column) and SARIF (`properties.category`) show it;
  - headline counts use the categories;
  - remediation advice for control observations says "correct the configuration".
- **Unchanged:** the release-gate rules (ADR-0041). An open High/Critical control observation still blocks a
  release as established evidence, but it is never counted or described as a vulnerability.
- **Precision:**
  - The static sets have no confirmed vulnerabilities, so their confirmed-vulnerability precision is undefined (not
    100 %).
  - The original 0/2 stays in history.
  - Confirmed-vulnerability precision is measured on the runtime held-out set: 6/6.

### 3.13 Ground-truth review (owner directions 2026-12-04)

The ground-truth matrix shows each original classification next to the proposed one, with evidence and the official
ASVS text references. The frozen ground truth is unchanged.

**Proposals that need the owner's approval:**
- `h-logic`: ASVS V2.3.2 → V2.2.1.
- `h-compare`: split into a timing item (CWE-208, low, V11.2.4) and a fail-open item (CWE-636, medium, V16.5.3).
- `h-cmdi`: high → critical (unauthenticated, network-reachable).
- `v-envtoken`: medium → high (the same credential as `v-ghtoken`).
- `h-token`: high → medium (no reset-consuming flow in the snapshot; Bandit's LOW and SAFE's final medium are kept
  as values).
- Adding the 8 ground-truth gaps (Matrix 4).

**Not needing approval:**
- `v-cmdi` stays high: no untrusted entry point is visible.
- `v-pem`: the original miss is kept, and the new secret-detection set detects a well-formed key 1/1.
- Static v1's `mktemp` uses CWE-377, which the pinned CWE 5.0 marks deprecated. Its detection result is unaffected.

### 3.14 Owner ground-truth decisions of 2026-12-05 and ground truth v2

**Decisions:**
- The five classification changes are approved: `h-logic` → V2.2.1; `h-compare` split; `h-cmdi` critical under the
  documented threat model, with no CVSS invented; `v-envtoken` high; `h-token` medium.
- The eleven additions are approved, subject to adjudication.
- `v-cmdi` stays high and `v-pem` stays a historical miss.

**Applied** as `tests/ai_eval_ground_truth_v2.py` (version `ai-eval-ground-truth-v2`):
- 38 items, of which 37 are scored and 1 is unconfirmed;
- a change ledger of 20 entries;
- corpus v1's ground truth is unchanged, with its hash pinned by a test.

**Adjudication of the additions** (details in the ledger and Matrix 5 of the ground-truth matrix):

| Addition | Result |
|---|---|
| `svc-beta` record-kind confusion (CWE-843, high) | **Demonstrated** by running the fixture's store: `Invoice.get(1)` returns the User object, so `GET /invoices/<id>` discloses password hashes and reset tokens to any caller with an (unverified, forgeable) token |
| `svc-beta` duplicate identifiers (CWE-694, medium) | **Demonstrated**; location corrected to `store.py:25` (key from the table size; deletion at :10 triggers it) |
| `svc-beta` attribute exposure (CWE-200) | **Corrected** from high at :30,79 to **low at :79** (the caller's own record). The :30 exposure is the impact of CWE-843 and is not counted twice |
| `svc-beta` reset enumeration (CWE-204, low), balance race (CWE-362, medium) | kept, source-confirmed |
| `svc-gamma` unauthenticated settings (CWE-306, medium), login throttling (CWE-307, low) | kept, source-confirmed |
| `svc-gamma` fixed `/tmp` output path (CWE-379, low) | kept. CWE-379 is appropriate: CWE-377 is deprecated in CWE 5.0, CWE-378 concerns the file's own permissions, and CWE-59 is the platform-dependent link variant. Exposure needs local access, and the file is world-readable under the default umask |
| `svc-epsilon` lost update (CWE-362, medium) | **Demonstrated** with a forced interleaving of the fixture's store: the transfer's debit is reverted and its credit kept |
| `svc-epsilon` registration race (CWE-367, low) | kept, source-confirmed |
| `svc-epsilon` timing enumeration (CWE-208, low) | **UNCONFIRMED.** The code-path asymmetry (an Argon2 hash only for existing accounts) is in the source, but no timing was measured (argon2-cffi absent; nothing downloaded). Excluded from recall denominators; a model finding on it is neither a true nor a false positive |

**Retrospective scores against v2:**
- held-out 27/27, visible 7/8, epsilon residual 2/2;
- 1 AI finding falls on the unconfirmed item;
- these are reported only as retrospective. They are **not independent validation**: the additions came from the
  evaluated model's own findings.

All frozen-v1 scores above are unchanged.

### 3.15 Reporting corrections (matrix review, 2026-12-05)

| Observation | Correction |
|---|---|
| 26/26 ASVS references valid | Now reported as "exist in the pinned catalog (existence only)". Semantic mapping accuracy is a separate measurement (review prompt v2), and one reference was corrected by hand (`h-logic`) |
| Unexecuted round-3 sessions shown as "AI miss" | Sessions without model output are now **PENDING (not measured)** in the scorer and the matrix, never misses |
| 22/22 vs 22/23 | Both reported: 22/22 required deterministic detections (the regression criterion), 22/23 overall |
| Well-formed RSA key: "not evaluated" (Matrix 2) vs "1/1" (Matrix 3) | Matrix 2 read a validation run from before the set existed. The matrix script now measures held-out v2 and the secret set fresh. Result: TP |
| Deprecated CWE mappings | Static v1 `mktemp` (CWE-377, deprecated): revised classification CWE-367, recorded in the matrix; its TP result is preserved. `h-logic`'s CWE-840 is a CWE Grouping, noted in v2 but not changed (outside the decision) |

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
