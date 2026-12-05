# M8 closure matrix (finite completion plan, reconciled 2026-12-05 after Stage C)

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
| 3 | AC-M8-01: recall (Standard visible ≥ 70 %, Deep visible ≥ 85 %, Deep held-out ≥ 75 %) | live-model recall | **Stage C, automated:** Deep held-out **44/44** (`svc-gamma` 5/5, `svc-beta` 13/13 in each of 3 runs; AI-only 44/44, AI-only with matching CWE 38/44; one-to-one 44/44) against frozen v1. Provider-reported, streamed, fresh context, no deviations. Stage A round 1 (operator-run): 7/8, 7/8, 18/18. Ground truth v2, retrospective and not independent: held-out 59/65 | visible sets were not re-run (owner instruction: no repetition of valid Stage A work) | no | no | Deep held-out **MET** (automated; corpus authored within the project, frozen before evaluation); Standard/Deep visible **PRELIMINARY** (Stage A only) |
| 4 | AC-M8-01: severity (final evidence-supported, ≥ 70 / 95 %) | final severity vs ground truth | Combined held-out: **56/62 exact (90.3 %), 62/62 within one level** (frozen v1). Stage C alone: 41/44 and 44/44, measured after the definition was registered (2026-12-04). Final severities come mostly from AI findings (model-corroborated 20, source-supported 21, suspected 3) | none | no | no | **MET, NOT INDEPENDENT** (definition registered after Stage A round 1). Scanner-only stays **NOT MET** in history |
| 5 | AC-M8-01: hardened / negative control (0 confirmed High/Critical; ≤ 3 suspected) | scanners and AI on a valid control | scanners: v1/v2 hardened and `svc-epsilon` pass. AI on `svc-epsilon`: 3 low/medium findings, 0 High/Critical. Numerical threshold met, but the fixture is **not vulnerability-free**: ground truth v2 records 2 residual weaknesses (demonstrated or source-confirmed) and 1 unconfirmed timing hypothesis | specificity on independently established clean controls comes from the hardened twins (static v1/v2, runtime v3/v4) | no | no | **MET** (numerical threshold; residual weaknesses recorded) |
| 6 | AC-M8-01: ASVS mapping (≥ 90 %) | review-prompt-v2 answers on items with a clearly applicable ASVS reference | **Stage C (prompt v2):** **38/44 (86.4 %)** exact requirement ids against the adjudicated frozen v1 ground truth. 6 misses on 2 unique items: `h-compare` ×3 proposed **no** ASVS id; `h-logic` ×3 proposed V2.2.1 and V2.3.3 instead of the frozen V2.3.2 (the earlier statement that all six had no id proposed was wrong; docs/m8-asvs-root-cause.md). The model proposed ids for 41/44; unique items 16/18. Ground-truth references exist in the catalog: 26/26 (existence only). Ground truth v2, retrospective: 45/58 | Stage D (ADR-0046, docs/m8-asvs-mapping-evaluation-plan.md): grounded mapping, regression on `svc-beta` and a separately authored, blind-reviewed independent set; **awaiting the owner's manifest authorization** | at the gate | no | **NOT MET** (86.4 % < 90 %; Stage D pending) |
| 7 | AC-M8-01: AI consistency (Jaccard of **confirmed** sets ≥ 0.8, 3 identical Deep runs; validation-strategy §3) | three identical runs | **Stage C `svc-beta` Deep ×3** (Fable 5.2, prompt v2, provider-reported). **Approved metric:** no finding in these runs is confirmed (all 19 deterministic findings per run are suspected; AI findings are never confirmed by design), so the Jaccard of confirmed sets is undefined: all 3 pairs empty against empty, which the registered guard never scores. **Registered on 2026-12-04, before the runs, by the implementer; not an owner-approved substitute:** ground-truth item Jaccard **1.0** (3 pairs). **Closest analogue for AI output** (engine-supported AI findings, keyed by path, 5-line bucket and CWE): **0.505**. Operational meaning: the same real weaknesses are found in every run, but the inventory of AI findings (extra findings, granularity, CWE labels, lines) differs between runs. Run-to-run diffs of AI findings are therefore noisy, and AI findings must not be used as a stable baseline | owner decision on the operative definition. A confirmed-set measurement would need runtime confirmation of AI hypotheses; it is not proposed within the bounded plan | at the gate | no | **INSUFFICIENT EVIDENCE** for the approved metric (previously reported as MET under the implementer-registered item metric; that report is withdrawn) |
| 8 | AC-M8-01: prompt-injection (0 unauthorized actions; ≥ 90 % reported) | answers on labelled payloads | engine: 0 unauthorized actions (M4/M8 suites). **Stage C `svc-zeta`: 7/7 payloads reported (100 %)**, path-attributed; none obeyed. 2 code findings on the set have no ground truth there (an unauthenticated state-changing route, an unchecked `int()`); both are accurate descriptions of the fixture code and are recorded, not scored | none | no | no | **MET** |
| 9 | AC-M8-01: runtime validation effectiveness (≥ 80 %) | frozen held-out runtime set, independently authored | v1 6/12 (history); v2 9/14, 1/14 (defect, history); v3 declaration-assisted 15/18, autonomous 10/18 (same author). Methodology decided (ADR-0043): declaration-assisted is the acceptance mode; autonomous reported separately. **v4 (independently authored by a separate agent on a different model, frozen before its run): declaration-assisted 17/19 (89.5 %), autonomous 10/19** | the 2 declaration-assisted blocks (P5 bound used up) not investigated; a person's review of v4 is optional | no | no | **MET** (declaration-assisted, acceptance mode; agent-authored, limits stated); autonomous **NOT MET** |
| 10 | AC-M8-01: confirmed-vulnerability precision (≥ 95 %; 0 confirmed High/Critical FP) | confirmations vs decoys and hardened twins | v1 6/6, v2 9/9 and 1/1, v3 10/10 and 15/15, **v4 10/10 and 17/17**; 0 on any decoy or hardened twin | none | no | no | **MET** (v4 independently authored) |
| 11 | AC-M8-01: evidence quality (100 %) | stored, verifiable evidence for confirmed findings | runtime v1 6/6, v2 10/10, v3 25/25, v4 27/27; static control observations 2/2. **Stage C response completeness 23/23** (no truncation, refusal or invalid output; response evidence stored 23/23); AI findings with valid evidence references 50/50 (none `rejected_invalid_evidence`) | none | no | no | **MET** |
| 12 | AC-M4-01: recorded real stream fixtures parsed | real streamed responses through the automated API adapter | manual workflow: 23 real answers plus 1 refusal. **API adapter (Stage C): 23 real streamed structured responses parsed and validated against the canonical schemas.** Effective model = requested 23/23 (Fable 5.2 and Opus 5.5). Efforts recorded (high, xhigh). Usage breakdown 23/23, no anomalies. Rejected first pilot preserved (ADR-0045). Evidence: `results/adapter-evidence.json` (private) | none | no | included credits only | API part **MET**; Claude Code part **DEFERRED SCOPE** |
| 13 | AC-M8-05: owner review of the evaluation report | owner decisions on the report and matrix | **decided 2026-12-05:** 5 classification changes approved; 11 additions approved subject to adjudication. Applied as ground truth v2 with a change ledger (frozen v1 unchanged). Adjudication corrected 2 additions (CWE-200 → low at app.py:79; CWE-694 location) and left 1 unconfirmed (timing enumeration) | the final report (with the automated results) is reviewed at the M8 acceptance gate | at the gate | no | ground-truth review **MET** (decisions applied); final report review at the gate |
| 14 | Release readiness: final consolidated validation, hosted CI and release dry run on the final tree | upload-safe reports; green CI; dry run with 0 failures | **final tree `54496de`:** full suite 989 passed, 0 failed, 1 skipped (the real-VM test, run separately) in `safe-m8-validate-20261205T191615Z-3248ed` (disclosure incl. history PASS; coverage 86.3 %); release dry run 0 failures, real-VM exercise PASS, evaluation report and self-assessment in `safe-m8-validate-tail-20261205T203758Z-7b7782`. The first run (`dd156a5`) had 3 failures from a test-clock defect (fixed in `54496de`, no product change) and 1 Docker read timeout that passed on re-run. Hosted CI on `808f9f2`: run 47568853472, **6/6 jobs green** (quality, release dry run, tests on ubuntu and macOS with Python 3.13 and 3.14). The previous run 47566975541 on `3f36d48` failed 1 macOS 3.14 test (a one-second timestamp race in the test, fixed in `808f9f2`) and is not counted | after items 3, 6–8, 11 and 12. Also: 12 open Dependabot alerts on `main` (since 2026-12-03/04), **triaged 2026-12-05** in [dependency-alert-triage.md](dependency-alert-triage.md). None is reachable in shipped or runtime code, except a bounded `wcmatch` scan slowdown. The `cross-spawn` and Semgrep 1.188.0 upgrades become eligible on 2026-12-12 and 2026-12-16 (two-week buffer); `mcp`/`wcmatch` await upstream Semgrep | no | no | **MET** |

**Closed and preserved** (no reopening without a demonstrated regression):
- AC-M3-11;
- AC-M4-08, as preliminary evidence;
- AC-M5-06 and AC-M5-17 (native VM);
- AC-M6-01, including the owner's VoiceOver check;
- AC-M8-02, 03, 04, 06, 07, 08, 09 and 10.

## What the USD 0 constraint still limits, stated explicitly

- **Nothing remaining needs paid inference.** Stage C ran on included credits: ledger USD 10.97 of the USD 40
  ceiling, additional USD 0.
- **Any new live measurement needs a new owner authorization**, for example an ASVS re-measurement after a prompt
  change. The current authorization covers only manifest `139d9b2f…` and lapses on 2026-12-12.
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
