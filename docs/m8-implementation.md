# M8 implementation: security assurance and release-readiness validation

- **Status:** at the M8 readiness gate, **not complete**.
- **Outstanding mandatory verification:**
  - real-model AI validation (AC-M4-01/08 and the model part of AC-M8-01);
  - native macOS runtime testing in a disposable VM (AC-M5-06/17).

  Both need owner decisions (`docs/m8-owner-decision-package.md`).
- **Not done:** no M9 work, no v1.0 publication, no tag or release.

## What changed

| Area | Change | Evidence |
|---|---|---|
| R-48 | Narrow conditional acceptance; excluded conditions tested | ADR-0035, `docs/risk-acceptances/R-48.json`, `tests/test_m8_r48.py` |
| AC-M3-11 | Baselines 1.2.0; 1.1.0 archived and reproducible | `docs/ac-m3-11-change-matrix.md`, ADR-0034, `tests/test_m8_baselines.py` |
| TOOL-05 | OS-package/image (`osv-os`) and IaC (`semgrep-iac`) scanning, offline | ADR-0033, `tests/test_m8_containers.py` |
| Detection evaluation | Held-out set v1, independent ground truth, per category and methodology | ADR-0036, `tests/heldout_fixtures.py`, `tests/test_m8_detection_eval.py` |
| Fault campaigns | Failure/recovery (131), authorization (8,960 decisions), gate properties (2,000) | `tests/test_m8_failure_campaign.py`, `tests/test_m8_authorization_campaign.py`, `tests/test_m8_gate_properties.py` |
| Containment | Seatbelt enforcement probe; fail closed | ADR-0036, `docs/sandbox-alternatives.md`, `tests/test_m8_sandbox_probe.py` |
| Self-assessment | SAFE on its own committed source; independent triage; defect fixed and retested | `docs/m8-self-assessment.md` |
| Console | UI-02; WCAG 2.2 AA audit and fixes | `tests/test_m8_ui02.py`, `docs/wcag-2.2-audit.md`, `tests/test_m8_wcag.py` |
| Release readiness | Dry run, notices, SBOM, checksums, provenance, upgrade/rollback, CI rehearsal job | `tools/release_dryrun.py`, `tools/third_party_notices.py`, `.github/workflows/ci.yml` (`release-dry-run`) |
| AI D3/D5 | Provider documentation review, bounded live plan, decision package | `docs/m8-ai-provider-review.md`, `docs/m8-owner-decision-package.md` |

## Defects found and corrected in M8

1. **Excluded phases crashed the runner.** The planner recorded the availability `excluded`, which the
   database's CHECK constraint refuses. Any static run with deselected disciplines crashed the runner. Now
   `not_authorized`, with a regression test (`test_static_run_with_deselected_disciplines_completes`).
2. **Rule ids leaked local paths** (self-assessment). Semgrep prefixes community rule ids with the rule
   directory's dotted path, so findings, SARIF and reports carried the owner's home directory and username.
   Fixed by `normalize_rule_id`; unit test, plus an assertion over the real-scanner evaluation.
3. **SIGN-3 and LA-2 checks were inaccurate** (AC-M3-11 review). Hardened runtime was demanded of libraries,
   and `-c` was detected only as the second argument. Both fixed.
4. **Console accessibility.** Six WCAG defect classes fixed (see the audit).
5. **Containment trusted the binary's presence.** An enforcement probe was added.
6. **A stop could turn a resumable assessment into a failure** (found by hosted CI run 47238465039 and
   reproduced locally under CPU contention).
   - When a stop won the race against dispatch, the runner's refusal to start the unit was handled as an
     internal crash, and the never-started unit was marked FAILED. The resume then failed.
   - Fix: the refused unit stays PENDING. A deterministic regression test was added. Under load, 10 of 10
     stop/resume runs now pass (previously 1 failure in 6).
   - The same race is the likely cause of the intermittent hosted `stop_resume_determinism` self-test failure
     recorded in M7.
7. **Fault injection was timing-dependent.** The "crash while the worker runs" fault could miss on a loaded
   host. The synthetic worker now holds briefly after its first progress record. The campaign's unit timeout
   and concurrency now follow the host.

## Validation

- **Commands:** `bash ~/Claude/safe-m8-validate.sh` (consolidated; runlog standard). It covers:
  - every M7 gate;
  - third-party notices drift;
  - the enforcement probe;
  - the full suite, including M8 campaigns, evaluation and WCAG;
  - the release dry run;
  - the self-assessment.
- **Results:** recorded in `PROJECT-STATUS.md`.
- **Hosted CI** is recorded separately from local validation; skips are never passes.

## Readiness statement

SAFE is **not** release-ready for v1.0:
- the model-based and native-runtime verification required by the acceptance criteria has not been
  performed;
- the owner's review of the evaluation report (AC-M8-05) is pending.

Deterministic static analysis, containerized dynamic testing, governance, reporting and the console are
validated locally on Apple silicon macOS. Linux is experimental.

## Continuation (2026-12-04): owner decisions

| Area | Change | Evidence |
|---|---|---|
| Model selection | Fable 5.2 for Standard/Deep (High; Extra High for complex reasoning); independent Opus 5.5 challenge; versioned identities only | ADR-0038, `tests/test_m8_ai_live_prep.py` |
| Stage A (manual) | Ground-truth-free corpus, request files, import and scoring loop; operator-declared provenance | `tools/m8_stage_a.py`, `tests/ai_eval_corpus.py`, `tests/ai_eval_score.py`, `tests/test_m8_ai_eval_harness.py`, docs/m8-live-ai-owner-guide.md |
| Stage C (API) | Official SDK 2.9.0; Keychain credentials; preflight refuses without recorded authorization | `tools/m8_stage_c.py`, ADR-0038 |
| AC-M3-11 | Catalogs 1.2.1 (process-identity clarifications); closed | docs/ac-m3-11-change-matrix.md |
| Accessibility | Persistent live regions (4.1.3) | docs/wcag-2.2-audit.md |
| Native VM | Tart backend, null network, isolation gate, sweep, synthetic native app and probe | ADR-0037, `src/safe_framework/runtime/macos_vm.py`, `tools/m8_vm.py`, `tests/test_m8_macos_vm.py`, docs/m8-vm-owner-guide.md |
| Evaluation report | Composed from measured inputs only | docs/m8-evaluation-report.md, `tools/m8_eval_report.py` |
