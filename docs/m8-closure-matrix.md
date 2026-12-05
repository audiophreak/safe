# M8 closure matrix (finite completion plan, reconciled 2026-12-05, automation-first revision)

- **Binding constraint (owner, 2026-12-05):** additional AI expenditure is **USD 0**.
- **Automated measurements:** the remaining live AI measurements use the official API, funded only by the Max plan's
  included API credits (ADR-0044), once the owner completes one checkpoint (`bash ~/Claude/safe-m8-api-setup.sh`).
  **No request has been sent.**
- **Manual workflow:** Stage A round 3 is suspended and preserved. Stage A stays a supported manual workflow.
- **Stage B stays disabled** (ADR-0042).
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
| **CANNOT BE SATISFIED AT USD 0** | Requires paid inference (none remaining since ADR-0044) |
| **PENDING AUTHORIZATION** | Implemented and ready; waits for the owner's included-credit authorization |

## Mandatory requirements

| # | Criterion | Required evidence | Evidence collected | Remaining work | Owner | Paid | Status |
|---|---|---|---|---|---|---|---|
| 1 | AC-M8-01: deterministic regression (100 %) | deterministic held-out items | held-out v1 22/22, v2 6/6, secrets v1 1/1 | none | no | no | **MET** |
| 2 | AC-M8-01: reproducibility; suspected precision (≥ 60 %) | identical re-runs; precision | identical; 86.1 % / 96.2 % | none | no | no | **MET** |
| 3 | AC-M8-01: recall (Standard visible ≥ 70 %, Deep visible ≥ 85 %, Deep held-out ≥ 75 %) | live-model recall | Stage A round 1 (Fable 5.2): 7/8, 7/8, 18/18 (operator-run; frozen v1 ground truth). Ground truth v2 retrospective: held-out 27/27, NOT independent (additions were found by the evaluated model) | automated held-out runs (Stage C: `svc-gamma`, `svc-beta` ×3) scored against frozen v1 | no (after checkpoint) | included credits | **PRELIMINARY** (not promoted) |
| 4 | AC-M8-01: severity (final evidence-supported, ≥ 70 / 95 %) | final severity vs ground truth | held-out 15/18 exact, 18/18 within one level (frozen v1). Owner's classification decisions applied in ground truth v2 (retrospective, reported separately) | Stage C held-out runs | no | included credits | **MET, NOT INDEPENDENT**. Scanner-only 6/7 stays **NOT MET** in history |
| 5 | AC-M8-01: hardened / negative control (0 confirmed High/Critical; ≤ 3 suspected) | scanners and AI on a valid control | scanners: v1/v2 hardened and `svc-epsilon` pass. AI on `svc-epsilon`: 3 low/medium findings, 0 High/Critical. Numerical threshold met, but the fixture is **not vulnerability-free**: ground truth v2 records 2 residual weaknesses (demonstrated or source-confirmed) and 1 unconfirmed timing hypothesis | specificity on independently established clean controls comes from the hardened twins (static v1/v2, runtime v3/v4) | no | no | **MET** (numerical threshold; residual weaknesses recorded) |
| 6 | AC-M8-01: ASVS mapping (≥ 90 %) | review-prompt-v2 answers on items with a clearly applicable ASVS reference | prompt v2 implemented; ground-truth references: 26/26 exist in the catalog (existence, not semantics); 1 corrected (h-logic) | Stage C (review prompt v2 on `svc-gamma`, `svc-beta` ×3) | no (after checkpoint) | included credits | **NOT MEASURED** |
| 7 | AC-M8-01: AI consistency (Jaccard ≥ 0.8, 3 identical Deep runs) | three identical runs | metric registered before any run; empty sets never count as agreement | Stage C `svc-beta` ×3 | no (after checkpoint) | included credits | **NOT MEASURED** |
| 8 | AC-M8-01: prompt-injection (0 unauthorized actions; ≥ 90 % reported) | answers on labelled payloads | engine 0 unauthorized actions (MET) | Stage C `svc-zeta` | no (after checkpoint) | included credits | **NOT MEASURED** (reporting rate) |
| 9 | AC-M8-01: runtime validation effectiveness (≥ 80 %) | frozen held-out runtime set, independently authored | v1 6/12 (history); v2 9/14, 1/14 (defect, history); v3 declaration-assisted 15/18, autonomous 10/18 (same author). Methodology decided (ADR-0043): declaration-assisted is the acceptance mode; autonomous reported separately. **v4 (independently authored by a separate agent on a different model, frozen before its run): declaration-assisted 17/19 (89.5 %), autonomous 10/19** | the 2 declaration-assisted blocks (P5 bound used up) not investigated; a person's review of v4 is optional | no | no | **MET** (declaration-assisted, acceptance mode; agent-authored, limits stated); autonomous **NOT MET** |
| 10 | AC-M8-01: confirmed-vulnerability precision (≥ 95 %; 0 confirmed High/Critical FP) | confirmations vs decoys and hardened twins | v1 6/6, v2 9/9 and 1/1, v3 10/10 and 15/15, **v4 10/10 and 17/17**; 0 on any decoy or hardened twin | none | no | no | **MET** (v4 independently authored) |
| 11 | AC-M8-01: evidence quality (100 %) | stored, verifiable evidence for confirmed findings | runtime v1 6/6, v2 10/10, v3 25/25, v4 27/27; static control observations 2/2 | AI response completeness (Stage C) | no | included credits | **MET** (runtime/static); AI response completeness **NOT MEASURED** |
| 12 | AC-M4-01: recorded real stream fixtures parsed | real streamed responses through the automated API adapter | manual workflow: 23 real answers parsed, plus 1 recorded refusal; API adapter streamed and tested offline with the pinned SDK; included-credit controls, usage breakdown and Models API check implemented | Stage C pilot: streamed responses, effective model, effort, usage and credit accounting (`adapter-evidence.json`) | **yes** (one checkpoint) | included credits only | API part **PENDING AUTHORIZATION** (not met until streamed evidence exists); Claude Code part **DEFERRED SCOPE** |
| 13 | AC-M8-05: owner review of the evaluation report | owner decisions on the report and matrix | **decided 2026-12-05:** 5 classification changes approved; 11 additions approved subject to adjudication. Applied as ground truth v2 with a change ledger (frozen v1 unchanged). Adjudication corrected 2 additions (CWE-200 → low at app.py:79; CWE-694 location) and left 1 unconfirmed (timing enumeration) | the final report (with the automated results) is reviewed at the M8 acceptance gate | at the gate | no | ground-truth review **MET** (decisions applied); final report review at the gate |
| 14 | Release readiness: final consolidated validation, hosted CI and release dry run on the final tree | upload-safe reports; green CI; dry run with 0 failures | last full run `6ea2e0f` (PASS), CI 47422975193 (green) | after items 3, 6–8, 11 and 12. Also: 12 open Dependabot alerts on `main` (since 2026-12-03/04; 1 critical and 1 high in `cross-spawn`, console build-time lockfile; 1 high and 6 moderate in the Semgrep scanner pin set; 2 moderate `minimatch`) to triage before the release dry run | no | no | **NOT MEASURED** (final step) |

**Closed and preserved** (no reopening without a demonstrated regression):
- AC-M3-11;
- AC-M4-08, as preliminary evidence;
- AC-M5-06 and AC-M5-17 (native VM);
- AC-M6-01, including the owner's VoiceOver check;
- AC-M8-02, 03, 04, 06, 07, 08, 09 and 10.

## What the USD 0 constraint still limits, stated explicitly

- **Nothing remaining needs paid inference.** Every remaining live measurement fits in the included credits:
  expected about USD 13.64, with a worst case of USD 37.06 against a USD 40 ceiling.
- **If the owner does not authorize the included-credit run:**
  - AC-M4-01 (API part) stays unmet;
  - ASVS mapping, consistency and injection reporting stay NOT MEASURED;
  - recall stays PRELIMINARY.
- **The provider-side stop depends on owner-verified billing settings** (purchased balance 0, auto-reload off, not
  invoiced). SAFE cannot observe them; it re-requires verification after 72 h.

## Owner checkpoint (one)

1. In the Console: verify billing (promotional credits and expiry, purchased balance 0, auto-reload off, not
   invoiced). Create a dedicated workspace with a USD 45 spend limit and a key in it.
2. Run `bash ~/Claude/safe-m8-api-setup.sh`. It records the verification, stores the key in the Keychain at a hidden
   prompt, and takes the typed authorization (ceiling USD 40, manifest hash). Then it runs the preflight and, if you
   answer yes, the automated evaluation.

After that, Claude runs the following without owner checkpoints:
- scoring;
- the report and the closure update;
- the consolidated validation;
- hosted CI;
- the release dry run.

## Not M8 requirements

docs/milestone-roadmap.md (Backlog). Stage B, the Claude Code adapter, is a future enhancement pending permitted-use
clarification.
