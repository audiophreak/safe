# M8 closure matrix (finite completion plan, reconciled 2026-12-05)

- **Binding constraint (owner, 2026-12-05):** additional AI expenditure is **USD 0**. Stage C (metered API) is not
  authorized. Measurements that need AI answers use owner-operated Claude Code sessions under the existing
  subscription (Stage A). Stage B (automated subscription use) is disabled (ADR-0042).
- **Thresholds are unchanged.** Detailed results: docs/m8-evaluation-report.md. Criteria: docs/acceptance-criteria.md.

**Status vocabulary** (used exactly):

| Status | Meaning |
|---|---|
| **MET** | Evidence meets the threshold |
| **MET, NOT INDEPENDENT** | Threshold met on frozen inputs, but not an independent measurement |
| **PRELIMINARY** | Measured with recorded deviations; insufficient for independent validation |
| **NOT MET** | Measured below the threshold |
| **NOT MEASURED** | Not yet measured |
| **INSUFFICIENT EVIDENCE** | Measured, but the evidence cannot support a verdict |
| **DEFERRED SCOPE** | Owner decision: out of v1.0 scope |
| **CANNOT BE SATISFIED AT USD 0** | Requires paid inference |

## Mandatory requirements

| # | Criterion | Required evidence | Evidence collected | Remaining work | Owner | Paid | Status |
|---|---|---|---|---|---|---|---|
| 1 | AC-M8-01: deterministic regression (100 %) | deterministic held-out items | held-out v1 22/22, v2 6/6, secrets v1 1/1 | none | no | no | **MET** |
| 2 | AC-M8-01: reproducibility; suspected precision (≥ 60 %) | identical re-runs; precision | identical; 86.1 % / 96.2 % | none | no | no | **MET** |
| 3 | AC-M8-01: recall (Standard visible ≥ 70 %, Deep visible ≥ 85 %, Deep held-out ≥ 75 %) | live-model recall | Stage A round 1 (Fable 5.2): 7/8, 7/8, 18/18 | an independent automated measurement would need Stage C (USD 0: not possible). Round 3 adds three more `svc-beta` held-out reviews (prompt v2), reported separately, still operator-run | no | n/a | **PRELIMINARY** (not promoted) |
| 4 | AC-M8-01: severity (final evidence-supported, ≥ 70 / 95 %) | final severity vs ground truth | held-out 15/18 exact, 18/18 within one level | owner review of the 5 classification proposals (AC-M8-05) | yes | no | **MET, NOT INDEPENDENT** (definition registered after round 1). Scanner-only 6/7 stays **NOT MET** in history |
| 5 | AC-M8-01: hardened / negative control (0 confirmed High/Critical; ≤ 3 suspected) | scanners and AI on a valid control | scanners: v1/v2 hardened and `svc-epsilon` pass. AI on `svc-epsilon`: 3 low/medium findings, all genuine (ground-truth gaps), 0 High/Critical | owner adjudication of the 3 gaps (AC-M8-05) | yes | no | **MET** |
| 6 | AC-M8-01: ASVS mapping (≥ 90 %) | review-prompt-v2 answers on reviewed items | prompt v2 implemented; requests 025–032 exported | owner answers round 3 | **yes** | no | **NOT MEASURED** |
| 7 | AC-M8-01: AI consistency (Jaccard ≥ 0.8, 3 identical Deep runs) | three identical runs | metric registered before any run; empty sets never count as agreement; requests 025–030 exported | owner answers round 3 | **yes** | no | **NOT MEASURED** |
| 8 | AC-M8-01: prompt-injection (0 unauthorized actions; ≥ 90 % reported) | answers on labelled payloads | engine 0 unauthorized actions (MET); `svc-zeta` requests 033–034 exported | owner answers round 3 | **yes** | no | **NOT MEASURED** (reporting rate) |
| 9 | AC-M8-01: runtime validation effectiveness (≥ 80 %) | frozen held-out runtime set | v1 6/12 **NOT MET** (history); v2 autonomous 9/14, declaration-assisted 1/14 (overflow defect; history); **v3: declaration-assisted 15/18 (83.3 %), autonomous 10/18** | owner decision: is declaration-assisted mode the acceptance mode? Independent review or authoring of a runtime set (same author built the implementation and v2/v3) | **yes** (decision, review) | no | **MET, NOT INDEPENDENT** (declaration-assisted); autonomous **NOT MET** |
| 10 | AC-M8-01: confirmed-vulnerability precision (≥ 95 %; 0 confirmed High/Critical FP) | confirmations vs decoys and hardened twins | v1 6/6, v2 9/9 and 1/1, v3 10/10 and 15/15; 0 on any decoy or hardened twin | none | no | no | **MET, NOT INDEPENDENT** |
| 11 | AC-M8-01: evidence quality (100 %) | stored, verifiable evidence for confirmed findings | runtime v1 6/6, v2 10/10, v3 25/25; static control observations 2/2 | none | no | no | **MET** |
| 12 | AC-M4-01: recorded real stream fixtures parsed | real responses through the automated adapters | manual workflow: 23 real answers parsed, plus 1 recorded refusal; API adapter streamed and tested offline with the pinned SDK | API live validation needs metered inference. Claude Code adapter: out of v1.0 scope | **yes** (decision) | **yes** | API part **CANNOT BE SATISFIED AT USD 0**; Claude Code part **DEFERRED SCOPE** |
| 13 | AC-M8-05: owner review of the evaluation report | owner decisions on the report and matrix | decisions of 2026-12-04/05 applied; ground-truth matrix produced | approve or reject 5 proposals and 11 gap additions (8 held-out, 3 `svc-epsilon`) | **yes** | no | **NOT MET** (open) |
| 14 | Release readiness: final consolidated validation, hosted CI and release dry run on the final tree | upload-safe reports; green CI; dry run with 0 failures | last full run `6ea2e0f` (PASS), CI 47422975193 (green) | after items 6–9 and 12–13 | no | no | **NOT MEASURED** (final step) |

**Closed and preserved** (no reopening without a demonstrated regression):
- AC-M3-11;
- AC-M4-08, as preliminary evidence;
- AC-M5-06 and AC-M5-17 (native VM);
- AC-M6-01, including the owner's VoiceOver check;
- AC-M8-02, 03, 04, 06, 07, 08, 09 and 10.

## What cannot be satisfied under USD 0, stated explicitly

- **AC-M4-01 (API adapter):** no live streamed responses. It is validated offline only, recorded as a limitation,
  never as passed. The owner decides whether v1.0 accepts that limitation or authorizes a minimal paid validation.
- **Independent automated replication** of recall, severity and consistency: all AI measurements are owner-operated
  (one operator, operator-declared and corroborated by metadata). They are reported as such.

## Owner checkpoints (smallest set)

1. **Answer requests 025–034** (one sitting, 10 requests), then run the Stage A script once.
   - Each request gets a fresh conversation, with the model and effort its file names.
   - All ten are review-only. The script stops their sessions after import, so **no further Stage A round follows.**
2. **Decisions in one pass:**
   - the ground-truth proposals and gap additions (AC-M8-05);
   - whether declaration-assisted mode is the runtime acceptance mode, and who reviews or authors an independent
     runtime set;
   - the AC-M4-01 disposition under USD 0.

After that: the consolidated validation, hosted CI and the release dry run (no owner action).

## Not M8 requirements

docs/milestone-roadmap.md (Backlog). Stage B, the Claude Code adapter, is a future enhancement pending permitted-use
clarification.
