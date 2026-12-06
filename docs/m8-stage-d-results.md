# M8 Stage D results: grounded ASVS mapping, regression and independent evaluation

- **Run:** `safe-m8-stage-d-20261206T011951Z-1b296f`, 2026-12-06, commit `0a29140`. Manifest
  `m8-stage-d-manifest-v1`, sha256 `e69f48f6…49b7ec`, authorized by the owner at 01:18:48Z for that sha256 only.
- **Rules:** docs/m8-asvs-mapping-evaluation-plan.md, registered before the independent set was read and before any
  response existed. Nothing was tuned, rescored or re-run after the results were seen.
- **Plan and design:** docs/m8-stage-d-plan.md, ADR-0046. Root cause of the Stage C result: docs/m8-asvs-root-cause.md.

## 1. Execution and credits

| Check | Result |
|---|---|
| Offline preflight (authorization, manifest sha256, Keychain key present, ceiling) | passed before anything was sent |
| Sessions | 4 of 4 finished (pilot `svc-beta` accepted, then `svc-eta`, `svc-theta`, `svc-iota`); all AI work units settled |
| Inference requests | **20** (manifest: expected 20, at most 22); 20 succeeded; 0 retries; no fallback provider |
| Effective model = requested | 20/20 (Fable 5.2 review, architecture and threat model; Opus 5.5 challenge) |
| Usage | breakdown 20/20, no anomalies; 279,480 input and 213,697 output tokens |
| Stage C record | unchanged: 498 of 498 evidence and result files byte-identical (only the run lock file was rewritten); 0 changed rows in AI findings, requests, sessions, findings and evidence |

| Credits (included Max-plan API credits; SAFE's estimates, the Console is authoritative) | USD |
|---|---|
| Cumulative ceiling (first authorized 2026-12-05T16:23:41Z, unchanged) | 40.00 |
| Stage C | 10.97 |
| Stage D | 9.60 |
| **Cumulative** | **20.57** |
| Left under the ceiling | 19.43 |
| Additional (out-of-pocket) expenditure | **0** |

## 2. ASVS mapping

### 2.1 Baseline (preserved)

Stage C, review prompt v2, recollection only: **38/44 (86.4 %), NOT MET**. These are 44 observations of 18 unique
items, so the unique-item view is 16/18. The record and its score are unchanged.

### 2.2 Regression: set A (corpus v1 `svc-beta`, 13 items; not independent)

| Measure | Stage C (`svc-beta`, unique items) | Stage D (grounded) |
|---|---|---|
| Correct mapping | 11/13 (`h-compare`, `h-logic` missed in all 3 runs) | **12/13** |
| `h-compare` (CWE-208; frozen V11.2.4) | no id proposed | **V11.2.4**, correct |
| `h-logic` (CWE-840; frozen V2.3.2) | V2.2.1, V2.3.3 | V2.2.1, V2.2.3: still wrong under the frozen rule; V2.3.2 was not among the retrieved candidates |
| Recollection baseline (the reviewer's own ids) | — | 11/13 |
| Extra ids beside a correct id | — | 2 (`h-mass` V8.2.3; `h-debug` V15.2.3) |

Set A shows regression improvement only: the implementer knew the missed items.

### 2.3 Independent: set B (`asvs-independent-v1`, 36 items)

**Acceptance metric** (registered §4): detected applicable items whose grounded mapping has status `mapped` and at least
one acceptable id. The criterion is met only with ≥ 90 % on at least 20 such items.

| Measure | Result |
|---|---|
| **Mapping accuracy, 30 applicable items (all 30 detected)** | **29/30 (96.7 %), MET** |
| Mapping completeness (`mapped`) | 29/30 |
| Incorrect items (mapped, no acceptable id) | **0/30** |
| The one miss | `iota-10` (a profile endpoint returns the password hash): answered `not_applicable`. Its acceptable ids (V15.3.1, V14.2.6) were not among the retrieved candidates; the right answer among those candidates was `unresolved`. This is a semantic error in abstention, not a wrong mapping |
| Mapped ids outside the acceptable set (extra ids) | 5 of 38 (id-level precision 33/38, 86.8 %); each sits beside an acceptable id |
| Unsupported selections (rejected by SAFE's validation) | 2 across all Stage D sessions (cited text not in the requirement), 1 of them on a set B item (`eta-09`, whose other selection V2.3.4 is acceptable). Rejected selections never become mappings |
| Requirement-text citations | 60 accepted selections across Stage D: **60/60 verbatim** in the official ASVS 5.0.0 text, rechecked independently of SAFE's validator (shortest quote 42 characters) |
| Candidate retrieval recall (an acceptable id was offered) | 29/30 (the miss is `iota-10`) |
| Recollection baseline (the reviewer's own ids, scored the same way) | 28/30 |

**Not-applicable items (3; outside the acceptance metric):**

| Item | Detected? | SAFE's answer | Handling |
|---|---|---|---|
| `eta-12` | yes | `not_applicable` | correct |
| `theta-07` (low) | no | none | no mapping produced; nothing to judge |
| `iota-09` (low) | no | none | no mapping produced; nothing to judge |

**Ambiguous items (3; excluded by the registered rule, reported only):** `theta-12` mapped V2.4.1 (anti-automation;
the author and reviewer both chose V15.2.2); `iota-06` and `iota-12` answered `not_applicable`.

**Semantic review of the 5 extra ids** (implementer's judgment, not independent; neither the author nor the reviewer
listed any of them):

| Item | Acceptable | Extra | Judgment |
|---|---|---|---|
| `eta-08` debugger enabled | V13.4.2 | V15.2.3 (no development functionality in production) | defensible secondary |
| `theta-02` token expiry not checked | V9.2.1 | V7.4.1 (no use of a session after expiration) | defensible secondary |
| `theta-05` prototype pollution via merge | V15.3.6 | V15.3.3 (mass assignment) | **contestable**: related, loose |
| `iota-02` unbounded upload read | V5.2.1 | V5.2.4 (per-user file quota) | defensible secondary |
| `iota-08` unauthenticated environment dump | V13.4.5 | V8.2.1 (function-level access) | defensible secondary |

**ASVS criterion: MET** under the registered rule (set B 29/30 ≥ 90 % on 30 ≥ 20 items). Qualifications: set B was
authored and reviewed by isolated agents of one model family; extra ids lower id-level precision to 86.8 %.

### 2.4 Historical scores and the identifier-normalization defect

`tools/m8_asvs_retro.py` (offline, read-only, on a copy of the Stage C database):

| View | Original record | Corrected retrospectively |
|---|---|---|
| SAFE's catalog validation of the 57 proposed ids (47 of 50 Stage C AI findings) | validated 0, **unknown 57** (verbatim comparison of `V8.2.2` against `8.2.2`) | **validated 57**, unknown 0 |
| Stage C ASVS score (scorer) | 38/44 | **38/44**, recomputed from the same database: identical |
| Unique-item view | — | 16/18 (missed `h-compare`, `h-logic` in every observation) |

The defect was in SAFE's catalog validation (`ai/findings.py`), not in the scorer, which always normalized the `V`
prefix. It mislabelled the stored records but did not change any reported score. Both views are kept.

## 3. Registered secondary measurements on set B (§4a)

| Criterion | Threshold | Set B | Result |
|---|---|---|---|
| Deep held-out recall, one-to-one (combined; AI-only) | ≥ 75 % | 34/36 (94.4 %); 34/36. Window 35/36. Missed: `theta-07`, `iota-09` (both low, both not applicable for ASVS) | **MET (independent)** |
| Final evidence-supported severity, exact | ≥ 70 % | **16/34 (47.1 %)** | **NOT MET (independent)** |
| Final evidence-supported severity, within one level | ≥ 95 % | 34/34 (100 %) | MET |

**Severity, in detail.** Of the 18 disagreements, 16 rate one level **lower** than the set's author and 2 one level
higher; none differs by more than one level. Final severities came from AI findings (model-corroborated 25,
source-supported 8, suspected 1).

A comparison with the owner-reviewed corpus v1 for the same CWE (a diagnostic, nothing rescored):
- **Scale difference:** the author rated SQL injection and command injection critical where the owner rated the same
  CWE high in v1, and SAFE said high.
- **SAFE under-rating:** for CWE-639 (IDOR), CWE-601 (open redirect) and CWE-1321 (prototype pollution), SAFE rated
  lower than both the author and the owner's v1 rating.

The set's severities were never reviewed by anyone. Validation-strategy §3 assumes owner-reviewed severities. The
result stays as measured.

## 4. What Stage D does not show

- Set B shares one model family between author and reviewer. It is not agreement between independent humans.
- One session per service: no repetition, so nothing here bears on consistency (docs/m8-consistency-disposition.md).
- `svc-gamma` was not repeated (it would not have fitted the ceiling); set A is `svc-beta` only.
- Visible-set recall was not re-measured.
