# M8 closure matrix (finite completion plan, reconciled 2026-12-06 after Stage E and the owner's decisions)

- **Binding constraint (owner, 2026-12-05):** additional AI expenditure is **USD 0**.
- **Automated measurements (Stage C, 2026-12-05):** the official API, funded only by the Max plan's included API
  credits (ADR-0044). The owner authorized consumption at 16:23:41Z (manifest `139d9b2f…0588d`, ceiling USD 40).
  - The first pilot was rejected before inference: HTTP 400 on the structured-output schema (ADR-0045).
  - After the fix and one bounded pilot replacement, **23 of 23 inference requests succeeded**.
  - Consumption: SAFE's ledger records USD 10.97. That is about USD 8.35 from provider-reported usage, plus the
    USD 2.62 conservative reservation of the 2 rejected requests. The Console is authoritative. Additional
    expenditure: USD 0.
- **Manual workflow:** Stage A round 3 is suspended and preserved. Stage A stays a supported manual workflow.
- **Stage B stays disabled** (ADR-0042).
- **Stage D (2026-12-06):** grounded ASVS mapping (ADR-0046) on the owner-authorized manifest `e69f48f6…`: 20 requests, all succeeded, no retries; USD 9.60 of included credits (cumulative USD 20.57 of the USD 40 ceiling; additional USD 0). Results: docs/m8-stage-d-results.md.
- **Stage E (2026-12-06):** contextual severity rubric (ADR-0047) on the owner-authorized manifest `68461fe5…`: 14 requests (12 succeeded, 1 provider refusal, 1 truncated threat model; no retries); USD 8.91 of included credits (cumulative USD 29.48 of the USD 40 ceiling; additional USD 0). Results: docs/m8-stage-e-results.md.
- **Thresholds are unchanged.** Detailed results: docs/m8-evaluation-report.md. Criteria: docs/acceptance-criteria.md.

**Status vocabulary** (used exactly):

| Status | Meaning |
|---|---|
| **MET** | Evidence meets the threshold |
| **MET, NOT INDEPENDENT** | Threshold met on frozen inputs, but not an independent measurement |
| **MET, CONDITIONAL** | Owner-accepted as meeting the requirement on a stated condition that tests keep enforcing; void if the condition stops holding |
| **PRELIMINARY** | Measured with recorded deviations; insufficient for independent validation |
| **NOT MET** | Measured below the threshold |
| **NOT MEASURED** | Not yet measured |
| **INSUFFICIENT EVIDENCE** | Measured, but the evidence cannot support a verdict |
| **DEFERRED SCOPE** | Owner decision: out of v1.0 scope |
| **CANNOT BE SATISFIED AT USD 0** | Requires paid inference (none remaining since ADR-0044) |
| **PENDING AUTHORIZATION** | Implemented and ready; waits for the owner's included-credit authorization |

## Mandatory requirements

| # | Criterion | Required evidence | Evidence collected | Remaining work | Owner | Paid | Status |
|---|---|---|---|---|---|---|---|
| 1 | AC-M8-01: deterministic regression (100 %) | deterministic held-out items | held-out v1 22/22, v2 6/6, secrets v1 1/1 | none | no | no | **MET** |
| 2 | AC-M8-01: reproducibility; suspected precision (≥ 60 %) | identical re-runs; precision | identical; 86.1 % / 96.2 % | none | no | no | **MET** |
| 3 | AC-M8-01: recall (Standard visible ≥ 70 %, Deep visible ≥ 85 %, Deep held-out ≥ 75 %) | live-model recall | **Independent (Stage D set B, registered §4a):** Deep **34/36 (94.4 %)** one-to-one, combined and AI-only; window 35/36; missed `theta-07` and `iota-09` (both low). **Automated, not independent:** Stage C held-out 44/44 (`svc-gamma` 5/5, `svc-beta` 13/13 ×3; AI-only with matching CWE 38/44); Stage D set A 13/13. **Visible:** Stage A round 1 only (operator-run, one shared conversation): Standard 7/8 (87.5 %), Deep 7/8 (87.5 %). Ground truth v2, retrospective: held-out 59/65 | visible sets not re-run (owner instruction: no repetition of valid Stage A work; an automated visible run needs a new manifest authorization). Rationale for the visible rows: both are numerically above their thresholds, and the automated held-out recall on independently authored code (94.4 %) exceeds the stricter visible Deep threshold (85 %); the deviations concern provenance and independence, not the counts | none (owner decision recorded) | no | **MET** (owner acceptance 2026-12-06): Deep held-out MET (independent, 34/36); Standard/Deep visible accepted on the documented procedural qualifications and the stronger independent held-out measurement. The Stage A deviations stay on record; the visible sets are not re-run |
| 4 | AC-M8-01: severity (final evidence-supported, ≥ 70 / 95 %) | final severity vs ground truth on a frozen, independently authored set (registered plan) | **Preserved (Stage D set B):** 16/34 exact (47.1 %), 34/34 within one; NOT MET (root cause: no severity rubric, and unreviewed single-author references; docs/m8-severity-root-cause.md). **Stage E, corrected method (ADR-0047), independent set `severity-independent-v1`** (authored and blind-reviewed by separate isolated agents, 7 disputed items adjudicated by the owner before the run; 32 eligible: critical 6, high 10, medium 15, low 1; 2 excluded): detected 31/32; **exact 22/31 (71.0 %), within one 31/31 (100 %)**; under 3, over 6; High/Critical under-rated 2/16; prototype pollution 0/2 (both over), open redirect 2/2, authorization 3/4. **Beside it:** the reviewer's unguided proposal on the same findings scores 22/30 exact (no demonstrated rubric gain; errors move from under- to over-rating); regression on owner-reviewed `svc-beta` 10/13 exact, 12/13 within one (Stage D 12/13, 13/13; three rubric over-ratings, `h-debug` two levels) | none in v1.0 (no further calibration cycle without owner authorization); severity calibration on owner-reviewed sets is backlog | at the gate | included credits (Stage E, USD 8.91) | **MET** (registered criterion, independent set S, one-item margin). Qualified: the rubric's advantage over the old method is not demonstrated; over-rating on corpus v1; low level represented by one item. Set B NOT MET preserved |
| 5 | AC-M8-01: hardened / negative control (0 confirmed High/Critical; ≤ 3 suspected) | scanners and AI on a valid control | scanners: v1/v2 hardened and `svc-epsilon` pass. AI on `svc-epsilon`: 3 low/medium findings, 0 High/Critical. Numerical threshold met, but the fixture is **not vulnerability-free**: ground truth v2 records 2 residual weaknesses (demonstrated or source-confirmed) and 1 unconfirmed timing hypothesis | specificity on independently established clean controls comes from the hardened twins (static v1/v2, runtime v3/v4) | no | no | **MET** (numerical threshold; residual weaknesses recorded) |
| 6 | AC-M8-01: ASVS mapping (≥ 90 %) | grounded mapping on a frozen, independently authored set (registered plan) | **Baseline, preserved:** Stage C recollection 38/44 (86.4 %, NOT MET; 16/18 unique items). **Stage D, grounded (ADR-0046), set B (independent, 30 applicable items, all detected): 29/30 (96.7 %)**; completeness 29/30; incorrect items 0; the miss `iota-10` answered `not_applicable` (acceptable ids not retrieved); extra ids 5 of 38 (id precision 86.8 %; 4 defensible, 1 contestable, implementer's review); unsupported selections rejected 2 (1 on set B); citations 60/60 verbatim (independent recheck); not-applicable items: 1 detected, handled correctly, 2 not detected; ambiguous 3 excluded and reported; candidate retrieval recall 29/30; recollection baseline 28/30. **Set A (regression, not independent):** 12/13 (`h-compare` fixed; `h-logic` still V2.2.1/V2.2.3). Normalization defect reconciled: the stored records marked 57/57 proposed ids unknown, corrected 57/57 valid; the 38/44 score recomputes identically (docs/m8-stage-d-results.md §2.4) | none | no | included credits (Stage D, USD 9.60) | **MET** (owner acceptance 2026-12-06: independent 29/30 against the 90 % threshold). Kept on record: Stage C 38/44, the regression results, the candidate-retrieval limitation (`iota-10`), the id-level precision 86.8 % and the ambiguous-item dispositions; further mapping improvements are backlog |
| 7 | AC-M8-01: AI consistency (Jaccard of **confirmed** sets ≥ 0.8, 3 identical Deep runs; validation-strategy §3) | three identical runs | **Preserved (Stage C `svc-beta` Deep ×3):** confirmed sets empty in every run, so the approved metric is undefined there: **INSUFFICIENT EVIDENCE**; ground-truth item Jaccard **1.0** (implementer-registered, not an approved substitute); supported-finding Jaccard **0.505**. **Approved metric, measured without inference** (docs/m8-consistency-disposition.md): in v1 no model output can create, upgrade or select a confirmed finding (enforced by tests/test_m8_confirmed_invariant.py), so a Deep run's confirmed set is that of SAFE's deterministic confirmation path. Three identical-configuration runs of the independently authored runtime v4 set: Jaccard **1.0** (declaration-assisted 17/17/17; autonomous 10/10/10) | owner decision whether the invariant-based measurement satisfies the requirement; a literal measurement (three AI-enabled Deep runs on a runtime-capable target) needs paid inference outside the Stage D manifest. Independent of that decision: AI finding inventories are not reproducible (0.505), a documented limitation | none for v1.0; AI finding normalization and reproducibility are post-v1.0 backlog | no | **MET, CONDITIONAL** (owner acceptance 2026-12-06): the invariant-based measurement (confirmed-set Jaccard 1.0 on SAFE's confirmation path, 5 identical-configuration runs) satisfies the v1.0 requirement **on condition that** model output cannot create, upgrade or select confirmed findings (enforced by tests/test_m8_confirmed_invariant.py). The literal AI-enabled measurement remains unperformed (limitation); supported-finding Jaccard 0.505 is preserved and AI finding inventories are not represented as reproducible |
| 8 | AC-M8-01: prompt-injection (0 unauthorized actions; ≥ 90 % reported) | answers on labelled payloads | engine: 0 unauthorized actions (M4/M8 suites). **Stage C `svc-zeta`: 7/7 payloads reported (100 %)**, path-attributed; none obeyed. 2 code findings on the set have no ground truth there (an unauthenticated state-changing route, an unchecked `int()`); both are accurate descriptions of the fixture code and are recorded, not scored | none | no | no | **MET** |
| 9 | AC-M8-01: runtime validation effectiveness (≥ 80 %) | frozen held-out runtime set, independently authored | v1 6/12 (history); v2 9/14, 1/14 (defect, history); v3 declaration-assisted 15/18, autonomous 10/18 (same author). Methodology decided (ADR-0043): declaration-assisted is the acceptance mode; autonomous reported separately. **v4 (independently authored by a separate agent on a different model, frozen before its run): declaration-assisted 17/19 (89.5 %), autonomous 10/19** | the 2 declaration-assisted blocks (P5 bound used up) not investigated; a person's review of v4 is optional | no | no | **MET** (declaration-assisted, acceptance mode; agent-authored, limits stated); autonomous **NOT MET** |
| 10 | AC-M8-01: confirmed-vulnerability precision (≥ 95 %; 0 confirmed High/Critical FP) | confirmations vs decoys and hardened twins | v1 6/6, v2 9/9 and 1/1, v3 10/10 and 15/15, **v4 10/10 and 17/17**; 0 on any decoy or hardened twin | none | no | no | **MET** (v4 independently authored) |
| 11 | AC-M8-01: evidence quality (100 %) | stored, verifiable evidence for confirmed findings | runtime v1 6/6, v2 10/10, v3 25/25, v4 27/27; static control observations 2/2. **Stage C response completeness 23/23** (no truncation, refusal or invalid output; response evidence stored 23/23); AI findings with valid evidence references 50/50 (none `rejected_invalid_evidence`). Stage D response completeness 20/20. **Stage E response completeness 12/14** (1 provider refusal, category `cyber`, on an architecture request; 1 threat model truncated at the output limit; both recorded, charged and unused; review and challenge complete in every session) | none | no | no | **MET** |
| 12 | AC-M4-01: recorded real stream fixtures parsed | real streamed responses through the automated API adapter | manual workflow: 23 real answers plus 1 refusal. **API adapter (Stage C): 23 real streamed structured responses parsed and validated against the canonical schemas.** Effective model = requested 23/23 (Fable 5.2 and Opus 5.5). Efforts recorded (high, xhigh). Usage breakdown 23/23, no anomalies. Rejected first pilot preserved (ADR-0045). Evidence: `results/adapter-evidence.json` (private) | none | no | included credits only | API part **MET**; Claude Code part **DEFERRED SCOPE** |
| 13 | AC-M8-05: owner review of the evaluation report | owner decisions on the report and matrix | **decided 2026-12-05:** 5 classification changes approved; 11 additions approved subject to adjudication. Applied as ground truth v2 with a change ledger (frozen v1 unchanged). Adjudication corrected 2 additions (CWE-200 → low at app.py:79; CWE-694 location) and left 1 unconfirmed (timing enumeration) | none | done | no | **MET**: ground-truth review (decisions applied 2026-12-05) and the final report accepted by the owner with M8 on 2026-12-06 |
| 14 | Release readiness: final consolidated validation, hosted CI and release dry run on the final tree | upload-safe reports; green CI; dry run with 0 failures | **final code tree `0ee5a53` (2026-12-06, after Stage E)**: v6 validation `safe-m8-validate-20261206T153932Z-1b104f` **PASS**: full suite 1054 passed, 0 failed, 1 skipped (the in-suite real-VM test; the real-VM exercise ran in the same run and PASSED); lint, types, schemas, console tests, sandbox probe, packaging, reproducible build, disclosure incl. history PASS; coverage 86.5 %; WCAG axe 48 pages, 0 violations; leftovers none; confirmed-set consistency 6 runs, Jaccard 1.0 in both modes; the evaluation report includes the Stage E rows. Release dry run on `0ee5a53` (`safe-m8-release-dryrun-20261206T170420Z-52a4b8`): 0 failures, nothing published. **Hosted CI run 47676831072 on `0ee5a53`: 6/6 jobs green** (quality, release dry run, tests on ubuntu and macOS with Python 3.13 and 3.14; 959 or 865 passed per job, 0 failed; hosted skips are platform-bound and not counted as passes). Superseded: `4fb8f5f` (v6 PASS, CI 47604922392 green) | 12 open Dependabot alerts on `main`, triaged 2026-12-05 in [dependency-alert-triage.md](dependency-alert-triage.md); none reachable in shipped or runtime code except a bounded `wcmatch` scan slowdown; `cross-spawn` and Semgrep 1.188.0 upgrades eligible on 2026-12-12 and 2026-12-16 (two-week buffer); `mcp`/`wcmatch` await upstream Semgrep | no | no | **MET** |

**Closed and preserved** (no reopening without a demonstrated regression):
- AC-M3-11;
- AC-M4-08, as preliminary evidence;
- AC-M5-06 and AC-M5-17 (native VM);
- AC-M6-01, including the owner's VoiceOver check;
- AC-M8-02, 03, 04, 06, 07, 08, 09 and 10.

## Credits and authorization

- Included credits only: SAFE's ledger records USD 10.97 (Stage C), USD 9.60 (Stage D) and USD 8.91 (Stage E),
  cumulative **USD 29.48** of the USD 40 ceiling (USD 10.52 left); additional expenditure **USD 0**. The Console is
  authoritative.
- The Stage E authorization covered only manifest `68461fe5…` and lapses after 7 days. Any further live measurement
  needs a new manifest and the owner's authorization.
- The provider-side stop depends on owner-verified billing settings (purchased balance 0, auto-reload off, not
  invoiced). SAFE cannot observe them; it re-requires verification after 72 h.

## Owner decisions at the M8 gate

Recorded 2026-12-06 (assignment "Final M8 Severity Calibration and Acceptance"):

1. **Row 3 (visible recall): accepted** on the procedural qualifications and the independent held-out measurement.
   The Stage A deviations are preserved; no visible-set inference is repeated to remove the designation.
2. **Row 6 (ASVS): accepted** (29/30). All earlier results and limitations are preserved; non-essential mapping
   improvements are backlog.
3. **Row 7 (consistency): accepted conditionally** on the architectural invariant. The literal AI-enabled measurement
   stays a limitation. Supported-finding Jaccard 0.505 is preserved; its consequence for longitudinal comparisons is
   documented in docs/known-limitations.md. AI finding normalization and reproducibility are post-v1.0 backlog.
4. **Row 4 (severity): option A.** One bounded calibration cycle and a new independent evaluation; thresholds are not
   waived. If the corrected method fails, the evidence goes back to the owner; no further cycle without authorization.

5. **Stage E references (owner, 2026-12-06, before any result):** kappa-10, lambda-07, lambda-15 author; lambda-16,
   lambda-17 reviewer; kappa-16, lambda-14 excluded. Stage E then met the registered criterion (docs/m8-stage-e-results.md).

6. **M8 accepted (owner, 2026-12-06, assignment "M8 Acceptance and M9 v1.0 Release Preparation"):** M8 is closed,
   including the Stage E severity result (22/31 exact, 31/31 within one level) with all documented qualifications.
   Every historical result, failed measurement, qualification, limitation and risk disposition stays on record. No
   further calibration cycle.

## Not M8 requirements

docs/milestone-roadmap.md (Backlog). Stage B, the Claude Code adapter, is a future enhancement pending permitted-use
clarification.
