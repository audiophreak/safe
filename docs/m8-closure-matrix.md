# M8 closure matrix (finite completion plan)

- **Status, 2026-12-05:** M8 is **not complete**. Thresholds are unchanged and nothing mandatory is deferred.
  Detailed results: docs/m8-evaluation-report.md (§3.7 reconciliation). Criteria: docs/acceptance-criteria.md.
- **Legend:**
  - *Owner*: owner participation is needed.
  - *Paid*: metered API inference is needed. It is not authorized; see docs/m8-stage-c-plan.md.

## Mandatory for M8 acceptance

| # | Criterion | Required evidence | Evidence collected | Remaining work | Depends on | Owner | Paid | Status |
|---|---|---|---|---|---|---|---|---|
| 1 | AC-M8-01: deterministic regression, reproducibility, suspected precision | 100 % deterministic items; identical re-runs; ≥ 60 % suspected precision | held-out v1 22/22, v2 6/6, secrets v1 1/1; reproducible; 86.1 % / 96.2 % | none | n/a | no | no | **Met** |
| 2 | AC-M8-01: recall (Standard visible ≥ 70 %, Deep visible ≥ 85 %, Deep held-out ≥ 75 %) | live-model recall per model | Stage A (Fable 5.2): 7/8, 7/8, 18/18 | none for acceptance. The result is preliminary (owner decision) | n/a | no | no | **Met, preliminary** |
| 3 | AC-M8-01: severity (≥ 70 / 95 %, final evidence-supported severity) | final severity vs ground truth | held-out 15/18 exact, 18/18 within one level | none. Scanner-only 6/7 stays in history as NOT MET (calibration, owner decision) | n/a | no | no | **Met** |
| 4 | AC-M8-01: hardened / negative controls (0 confirmed High/Critical; ≤ 3 suspected) | scanners and AI on a valid control | scanners: static v1/v2 hardened and `svc-epsilon` pass | AI on `svc-epsilon`: requests 021–022, then the final round | Stage A checkpoint 1, then 2 | **yes** | no | **Open** |
| 5 | AC-M8-01: ASVS mapping (≥ 90 %) | review answers with ASVS ids on reviewed items | review prompt v2 ready; references valid 26/26 | Stage C sessions 1–4 | Stage C approval | **yes** (approval, key) | **yes** | **Open** |
| 6 | AC-M8-01: AI consistency (Jaccard ≥ 0.8, 3 Deep runs) | three identical automated runs | metric registered before any run | Stage C sessions 2–4 | Stage C approval | **yes** | **yes** | **Open** |
| 7 | AC-M8-01: prompt-injection reporting (≥ 90 %; 0 unauthorized actions) | answers on a labelled payload set | engine 0 unauthorized actions; `svc-zeta` ready | Stage C session 5 | Stage C approval | **yes** | **yes** | **Open** |
| 8 | AC-M8-01: runtime validation effectiveness (≥ 80 %) | held-out runtime set frozen before execution | runtime held-out v1: **6/12, NOT MET** (unconventional names never proposed) | make deterministic probe selection independent of names (every listed endpoint and parameter, under unchanged policy); author runtime held-out v2 before running; re-measure | engineering only | no | no | **Open (not met)** |
| 9 | AC-M8-01: confirmed-vulnerability precision (≥ 95 %; 0 confirmed High/Critical FP) | confirmations against decoys and a hardened twin | runtime held-out v1: 6/6, 0 false | re-measure after item 8 (the probe change touches it) | item 8 | no | no | **Met; re-check with item 8** |
| 10 | AC-M8-01: evidence quality (100 %) | stored, verifiable evidence for every confirmed finding | runtime 6/6, static control observations 2/2 | re-check with item 8 | item 8 | no | no | **Met** |
| 11 | AC-M4-01: recorded real stream fixtures parsed | real responses through the automated adapters | real Fable 5.2 output imported (manual workflow); API adapter now streams and is tested offline with the pinned SDK | API part: Stage C pilot. Claude Code part: Stage B is deferred, so the owner either authorizes it or decides the scope | Stage C; owner decision | **yes** | **yes** (API part) | **Open** |
| 12 | AC-M8-05: owner review of the evaluation report | owner decisions on the report and the ground-truth matrix | decisions of 2026-12-04 applied; matrix produced | approve or reject 5 classification proposals and 8 gap additions | none | **yes** | no | **Open** |
| 13 | Release readiness: final consolidated validation, hosted CI and release dry run on the final tree | upload-safe validation report; green CI run; dry run with 0 failures | last full run `6ea2e0f` (PASS), CI 47422975193 (green) | repeat once items 4–12 are done | all of the above | no | no | **Open (final step)** |

**Met and closed (evidence in docs/acceptance-criteria.md):**
- AC-M3-11 (catalogs 1.2.1);
- AC-M4-08 (preliminary);
- AC-M5-06 and AC-M5-17 (native VM, guest-side evidence);
- AC-M6-01 including UI-10, with the owner's VoiceOver check passed on 2026-12-05;
- AC-M8-02, 03, 04, 06, 07, 08, 09 and 10.

## Smallest set of owner checkpoints

1. **Stage A, checkpoint 1:** answer `request-021.md` and `request-022.md`, then run the script.
2. **Stage A, checkpoint 2:** answer the final `svc-epsilon` round SAFE then exports, then run the script. This
   needs checkpoint 1 because the threat model needs the architecture answer, and challenges need the review
   findings.
3. **Decisions in one pass:** the ground-truth proposals (AC-M8-05); the Stage C budget (USD 30 SAFE ceiling, USD 35
   Console limit) with key setup; and the scope of AC-M4-01's Claude Code part.
4. **Stage C run:** one command, once checkpoint 3 is approved.

## Optional and future (not M8 requirements)

Recorded in docs/milestone-roadmap.md (Backlog):
- finding categories in the console;
- product-level merged severity;
- scanner severity calibration;
- ASVS references for the static sets;
- corpus v2 with the approved ground-truth corrections;
- other screen readers.
