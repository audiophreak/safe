# SAFE framework completion plan (post-v1.0.0)

**Superseding owner direction (2026-12-10, revised 2026-12-13):** **Current readiness (2026-12-13): beta; standalone readiness candidate awaiting the owner's acceptance.** SAFE 1.2.0 completes the revised standalone deterministic profile ([issue #5](https://github.com/audiophreak/safe/issues/5), owner revision 2026-12-13; [supported profile and exclusions](https://github.com/audiophreak/safe/blob/main/docs/standalone-readiness-program.md)). It is not designated production-ready before that acceptance, and real application assessments stay on hold until the acceptance and a separate target and scope authorization. The maintenance-only outcome of M11 is historical; further framework work is tracked in issue #5 and docs/standalone-readiness-program.md. The original plan and accepted evidence below are preserved.

*Status: **approved by the owner on 2026-12-06 with the amendments in §8**; M11 (C1–C6) authorized. **Results accepted 2026-12-07** (AC-M11-14 NOT MET accepted as a documented limitation; AC-M11-18 deferred);
**v1.1.0 published and verified 2026-12-07** (tag `v1.1.0` on `a9ec49b`; docs/m11-release-readiness.md §7). M11 closed;
maintenance only.*

## 1. Objective and scope correction

The owner corrected the project objective on 2026-12-06:

- **The objective is to finish SAFE** as a reusable, standalone, operationally ready security assessment
  framework. v1.0.0 (published 2026-12-06) is the established baseline, not the end of framework development.
- **Operational assessments of real applications are no longer prerequisites for completion.**
  - M10 (Claude Status) is **suspended indefinitely**.
  - M12 (Target B) is **deferred indefinitely**.
  - Neither resumes without a new, explicit owner authorization.
- **Completion is validated only with** synthetic fixtures, purpose-built test applications and isolated
  environments. No operational application is used as a test target.
- **Constraints:**
  - additional out-of-pocket AI expenditure is USD 0;
  - no live inference without explicit authorization;
  - the existing security, isolation, evidence and governance controls, the runlog standard, and every dependency
    risk disposition stay in force.

**M10 state when it was suspended:**

- The owner-authorized AI phase had already run: 7 requests on included credits, about USD 7.47 by SAFE's estimate.
- The non-interference check passed after the run.
- Its evidence is preserved privately and unchanged, and its results are not adjudicated.
- The unused remainder of the M10 included-credit authorization was revoked in the isolated M10 workspace. The API
  credential itself was not touched.

## 2. Definition of SAFE framework completion

SAFE is **functionally complete** when all of the following hold:

1. Every **Required** gap in §3 is closed and its acceptance criteria in §5 are met. Each one is shown by automated
   tests on synthetic fixtures or purpose-built test applications, run locally and in hosted CI on the exact release
   candidate.
2. Every MUST requirement in [requirements.md](requirements.md) is in one of these states in
   [requirements-traceability.md](requirements-traceability.md):
   - **Verified**;
   - **Verified with a documented, owner-accepted limitation**;
   - **explicitly de-scoped** by a recorded owner decision.

   No MUST requirement is left at "Designed" or "Partial" without a decision.
3. [known-limitations.md](known-limitations.md), the traceability matrix, `PROJECT-STATUS.md` and the user manual
   agree with the code. No stale or contradictory status remains.
4. Two cases are reported honestly, never as passed:
   - capabilities that need live inference to measure effectiveness: implemented and validated with the
     deterministic and manual providers, and labelled "live effectiveness not measured" unless the owner separately
     authorizes an included-credit validation;
   - capabilities that depend on environment (the I3 VM, Docker, Seatbelt): their skips are reported as skips.
5. **SAFE 1.1.0 is released** under the existing release governance: signed provenance and SBOM attestations,
   the clean-home install check, and the owner's publication authorization.
6. The **Optional** enhancements in §4 are recorded as backlog with no completion dependency.

After completion, work continues only as **maintenance**: security fixes, dependency alerts within the two-week
buffer, and compatibility updates. Anything else is a new, separately authorized scope.

## 3. Framework gap matrix

**Status basis:**

- **V** = verified in this analysis, from code, CLI output or the M10 run records.
- **D** = taken from the project's own documents and not re-verified.

**Classification:**

- **R** = Required for completion.
- **O** = Optional enhancement.
- **S** = scope decision for the owner. The recommendation is given.

### 3.1 Original functional requirements not implemented

| ID | Gap | Source | Basis | Class |
|---|---|---|---|---|
| G-01 | **Native macOS runtime assessment.** `safe dynamic` refuses `macos_native` environments. The I3 Tart VM substrate exists (fresh clone per run, isolation verified inside the guest, verified cleanup) but is not wired into sessions. There is no process, filesystem, IPC or launchd observation of a native app | DYN-02 (MUST), PROF-01/04 (MUST), RES-03 | V (`dynamic/session.py`, `runtime/macos_vm.py`) | **R**: bounded native runtime sessions in the I3 VM (§5 C5) |
| G-02 | Native GUI automation (accessibility tree) | DYN-03 (SHOULD) | D | **O**: one AX smoke operation if C5 has room, otherwise backlog |
| G-03 | Native exploit validation (I3) | ISO-01…03, CAP | D | **S**: recommend de-scoping for 1.x |
| G-04 | Model-directed dynamic proposals. The adaptive loop uses only the deterministic synthetic proposal provider | AIDYN-01 (MUST) | D (v1.0.0 limitations) | **R**: route dynamic proposals through the existing AI provider abstraction, validated with fake and manual providers; live effectiveness is an **S** (owner-authorized included credits, optional) |
| G-05 | Fuzzing and AI adversarial test suites | CAP (NOT TESTED) | D | **S**: recommend de-scoping for 1.x |
| G-06 | Backup/restore, retention and controlled deletion. Today backup is a manual copy procedure (unsafe for a live SQLite database); there is no purge or retention command | DATA-03 (MUST) | V (CLI has no backup or purge command) | **R**: `safe backup create/verify/restore` through the SQLite online-backup API, plus an owner-only `safe assessment purge` that moves to quarantine/Trash |
| G-07 | API credential from the macOS Keychain. The API key is read from a named environment variable; the Keychain is used only by owner-side scripts | DATA-05 (MUST) | V (config `api_key_env`) | **R**: native Keychain lookup by service/account name (read at call time, never stored or logged) |
| G-08 | CPU/memory watchdogs and memory-pressure pause. Only disk safeguards exist; scanner memory is uncapped | RES-01 (MUST), RES-02 | D (known-limitations 1a, 6) | **R**: per-worker resource limits and RSS sampling with a reported stop. Memory-pressure *pause* is **O** |
| G-09 | CLI-01 names `discover`, `scan`, `review`. The released CLI covers them through `plan`, `assess --static` and `safe ai` | CLI-01 | V | **R** (documentation): record the mapping as the accepted design; no new commands |
| G-10 | Linux as a supported platform (the scanner sandbox is macOS-only) | ARC-06 | D | **S**: recommend keeping macOS-only for 1.x |
| G-11 | NFR-01/02/03 never measured (idle CPU/RSS, event latency, 10-second crash reconciliation) | NFR-01…03 | D | **R**: measurement tests only |

### 3.2 Partially implemented capabilities

| ID | Gap | Source | Basis | Class |
|---|---|---|---|---|
| G-12 | **Context-aware AI review partitioning and manifest preflight.** In the M10 run, one review unit planned at about 112k tokens became about 129k at request time and was denied by the 120k per-request limit. Its files were not AI-reviewed. The planner subtracts a fixed `OVERHEAD_TOKENS`, not the rendered request | AI-01/02 | V (M10 ledger; `ai/session.py` `build_plan`) | **R** |
| G-13 | **Token estimator under-counts.** `bytes/3` was 17–49 % below the provider-reported input tokens on all 6 M10 requests. The per-request "upper bound" is held only by output-token slack | AI-06, BILL | V (M10 ledger) | **R**: conservative, calibrated estimator with a reserved margin, and a plan-time check that the margin holds |
| G-14 | **Incomplete assessment coverage and recovery.** A denied, refused or truncated unit ends the session `COMPLETED_WITH_LIMITATIONS` with no owner path to re-plan it. Unreviewed files are not listed per assessment | LC, AI-01 | V (M10 session) | **R** |
| G-15 | **Provider refusal and truncated-response handling.** These are recorded, charged, not retried and reported, which is correct. What is missing is an owner-approved re-run of one unit, split smaller, inside the existing ceiling | AI-01, BILL | D (Stage E) + V | **R** (combined with G-14) |
| G-16 | **AI finding normalization and reproducibility.** Supported-finding Jaccard is 0.505 over three identical runs. AI findings cannot be compared across runs | VAL-02, EVD-04 | D (m8-consistency-disposition) | **R** (bounded): stable identities, cross-run matching, one registered measurement |
| G-17 | **Contextual severity calibration.** The rubric assumes network reachability when the deployment is not described, so it rates high. Scanner severities are rule-level | EVD, VAL-02 | D (Stage E) | **R** (mechanism): per-target deployment-context declaration used by the rubric and by scanner severity. A new accuracy measurement is **O** (it needs live inference) |
| G-18 | **Swift static-analysis coverage.** The pinned Semgrep registry has 0 Swift rules, so native Swift/Objective-C sources get only SAFE's generic checks | PROF-01 (MUST) | V (M10 artifact and source runs) | **R**: SAFE-authored Swift/Objective-C rule pack with vulnerable and hardened fixtures |
| G-19 | The disclosure manifest hash is recorded in the included-credit authorization but not compared with each request | AI-08, BILL | D (v1.0.0 limitations) | **R**: requests outside the authorized manifest are denied |
| G-20 | Assessment-level approvals (`WAITING_FOR_APPROVAL`, `safe approve/reject`) exist in the state machine with no code path | LC | D (known-limitations 3) | **R** (cleanup): document as reserved or remove; no new feature |
| G-21 | Autonomous runtime discovery cannot find routes the application neither links nor documents (10/19 versus 17/19 declaration-assisted); probes are GET-only | DYN-01, AIDYN | D | **S**: keep declaration-assisted as the acceptance mode (ADR-0043); documented limitation. POST-form probing is **O** |

### 3.3 Operational defects (found while preparing and running M10)

| ID | Defect | Basis | Class |
|---|---|---|---|
| G-22 | **API provider readiness and authorization status.** `safe ai providers` shows `anthropic_api` as "ready" with no billing record, and "ready" even after authorization is revoked. Requests are correctly refused | V | **R** |
| G-23 | **No command to show, record or revoke an included-credit or metered authorization.** These are manual `config.yaml` edits; the M10 revocation was such an edit | V | **R**: owner-only `safe ai billing show/set/revoke`, recorded as security events |
| G-24 | **Target AI permission management.** `ai_allowed` can be set only at registration; changing it needs a second target | V | **R**: owner-only `safe target ai-permission`, audited, never settable from the browser or by AI code |
| G-25 | **Python installation version selection.** `uv tool install` picked an older interpreter and failed (`requires-python >= 3.13`); the manual does not say `--python` | V | **R** |
| G-26 | **Tool inventory path display.** `safe tools list --json` shows a mangled `tools_dir` | V | **R** |

### 3.4 Security and isolation deficiencies

| ID | Item | Basis | Class |
|---|---|---|---|
| G-27 | Scanner containment depends on the deprecated `sandbox-exec`. An enforcement probe (ADR-0036) fails closed | D | **S**: accept and monitor for 1.x; alternatives stay documented (sandbox-alternatives.md) |
| G-28 | Same-user malware and the relay loopback port (R-48) | D | **S**: keep the existing acceptance, unchanged |
| G-29 | Redaction is pattern-based; injection markers are heuristic | D | Accepted limitation (unchanged) |

### 3.5 Reliability and recovery deficiencies

| ID | Item | Basis | Class |
|---|---|---|---|
| G-30 | Crash reconciliation within 10 s is functionally verified but not timed | D | **R** (part of G-11) |
| G-31 | Provider-side cancellation of in-flight requests is not guaranteed | D | Accepted limitation |
| G-32 | Snapshots: Git LFS objects as pointers, submodules not fetched | D | **O** |

### 3.6 Usability and configuration deficiencies

| ID | Item | Basis | Class |
|---|---|---|---|
| G-33 | The console does not show finding categories (ADR-0041); reports do | D | **R** (small) |
| G-34 | Guided provider setup (today a hand-edited `config.yaml`) | V | **R** (delivered by G-23) |
| G-35 | Product-level, weakness-grouped merged severity across scanner and AI findings | D | **O** (builds on G-16/G-17) |
| G-36 | PDF reports | D | **O** |
| G-37 | Workspace directory migration to `~/Developer/safe` | D | **S**: owner's choice; no completion dependency |

### 3.7 Documentation discrepancies (verified)

| ID | Discrepancy | Class |
|---|---|---|
| G-38 | Statuses in `known-limitations.md` contradict later milestones: item 2 ("adapters never run live"), item 6 (sleep prevention "not implemented"), item 9 (uninstall/upgrade), 10a ("nothing operational"), 2d (console gaps closed in M7) | **R** |
| G-39 | `requirements-traceability.md` is still headed "M6". PROF-01…05 and DATA-05 are "Designed"; RES-01, CLI-01, CI-01 and ARC-01 statuses predate M7–M9 | **R** |
| G-40 | `PROJECT-STATUS.md` milestone rows still list closed exceptions as open: M3 (AC-M3-11 closed 2026-12-04), M4 (live API validated in Stages C–E), M5 (I3 VM validated 2026-12-04) | **R** |
| G-41 | `cli-design.md` documents `discover`/`scan`/`review` (see G-09) | **R** |

### 3.8 Deferred capabilities needing an explicit scope decision

These are G-03, G-05, G-10, G-21, G-27 and G-37 above, plus:

| ID | Item | Recommendation |
|---|---|---|
| G-42 | Live validation of the Claude Code adapter (AC-M4-01, first half) | De-scope: it stays disabled and labelled unvalidated |
| G-43 | The metered (paid) API path, never exercised live | Keep disabled by default; unvalidated live (USD 0 policy) |
| G-44 | Fresh-machine install check in a separate macOS user account | Optional, owner-assisted, at the release checkpoint |
| G-45 | Live-model effectiveness measurements for G-04, G-16 and G-17 | Optional: one owner-authorized included-credit run at the release checkpoint, or none |

## 4. Required versus optional

**Required (28 gaps in 25 work items; G-15, G-30 and G-34 are delivered with G-14, G-11 and G-23): delivered and validated before 1.1.0**

| Area | Items |
|---|---|
| Native macOS runtime | G-01 |
| Model-directed dynamic proposals (offline-validated) | G-04 |
| Data and resource controls | G-06, G-07, G-08, G-11 (with G-30) |
| AI planning and authorization | G-12, G-13, G-14 (with G-15), G-19 |
| AI finding quality | G-16, G-17 |
| Swift/Objective-C coverage | G-18 |
| Operational defects | G-22, G-23 (with G-34), G-24, G-25, G-26 |
| Usability and cleanup | G-20, G-33 |
| Documentation | G-09, G-38, G-39, G-40, G-41 |

**Optional (backlog, no completion dependency):** G-02, G-21 (POST probing), G-32, G-35, G-36, G-44, G-45, and the
existing M8 backlog (ASVS retrieval improvements, corpus v2, scanner severity re-measurement on a new held-out set,
other screen readers).

**Scope decisions:**

| Gap | Recommendation |
|---|---|
| G-03, G-05, G-42 | De-scope |
| G-10, G-27, G-28 | Keep the current position |
| G-21 | Keep declaration-assisted as the acceptance mode |
| G-37 | Owner's choice |
| G-43 | Keep disabled |

## 5. Prioritized implementation sequence and measurable criteria

The milestone is a single **M11: Framework completion**, with six stages, two owner checkpoints (this plan, and the
release) and one hosted-CI run per release candidate.

Ordering principle: correctness and honesty first, then the stages that later work depends on, then the largest new
capability, then release hardening.

### C1: Correctness, honesty and documentation (G-09, G-20, G-22–G-26, G-33, G-38–G-41)

| Criterion | Measure |
|---|---|
| AC-M11-01 | Every SAFE defect recorded during M10 preparation and the M10 run (G-12, G-13, G-22, G-24, G-25, G-26) has a regression test that fails on 1.0.0 behaviour and passes after the fix |
| AC-M11-02 | `safe ai providers` reports one of `disabled`, `not authorized`, `authorized (included credits, ceiling X, remaining Y)` or `authorized (metered)`. It is never "ready" without an active authorization. Covered by tests for every state |
| AC-M11-03 | `safe ai billing show/set/revoke` and `safe target ai-permission` are owner-only (CLI or an authenticated console session only; AI, adapter and scanner code cannot import them; a test enforces this). Each change writes a hash-chained governance event. Revocation takes effect before the next request |
| AC-M11-04 | Installation instructions work from a clean home with an older default Python present (install check variant) |
| AC-M11-05 | Documentation is reconciled: no MUST requirement at "Designed" or "Partial" without a recorded decision; `known-limitations.md`, `PROJECT-STATUS.md` and the manual agree. Checked by a script that compares statuses between files |

### C2: AI planning, authorization binding and recovery (G-12, G-13, G-14, G-15, G-19)

| Criterion | Measure |
|---|---|
| AC-M11-06 | **Preflight renders every unit's actual request** (prompt, context, reserved space for upstream outputs) at plan time. No unit in an approved manifest can exceed the per-request limit at run time. Shown by a synthetic repository built to reproduce the M10 failure shape (no operational source used) |
| AC-M11-07 | **Token estimates** are conservative against recorded provider token counts from the synthetic M8 Stage C–E runs (no M10 evidence is used). The estimate is at or above the actual count for ≥ 99 % of recorded requests. The per-request upper bound holds without output slack |
| AC-M11-08 | **Unreviewed coverage is explicit.** Every file excluded from AI review, whether by plan, denial, refusal or truncation, is listed per assessment in the coverage report and the report formats |
| AC-M11-09 | **Owner-approved recovery** (`safe ai replan`): a denied, refused or truncated unit can be split and re-run only after the owner re-approves the delta manifest and within the remaining ceiling. Never automatically; no retries without approval. Covered by fake-provider tests for all three causes |
| AC-M11-10 | **Manifest binding:** a request whose context is not in the authorized manifest hash is denied and recorded. Test: a tampered work unit |

### C3: AI finding quality (G-16, G-17)

| Criterion | Measure |
|---|---|
| AC-M11-11 | **Stable AI finding identities** (normalized weakness class, location window, sink/source signature) and a cross-run matching report. One measurement, registered before it runs, on the recorded synthetic M8 three-run consistency set: matched-finding Jaccard ≥ 0.80. No tuning against that set after registration. A miss is reported, not iterated |
| AC-M11-12 | **Deployment-context declaration per target** (exposure, authentication in front, data sensitivity), with defaults that make "unspecified" explicit. The rubric and contextual scanner severities use it. Deterministic tests show the documented severity change for each context dimension. Accuracy is not re-measured (live inference) unless the owner authorizes G-45 |

### C4: Swift/Objective-C static coverage (G-18)

| Criterion | Measure |
|---|---|
| AC-M11-13 | **SAFE-authored Semgrep rule pack** for Swift and Objective-C covering at least these weakness classes, each with vulnerable and hardened fixtures:<br>• shell or command execution through `Process`/`NSTask`;<br>• writes to predictable temporary paths;<br>• symlink-following file operations;<br>• insecure unarchiving (`NSKeyedUnarchiver` without secure coding);<br>• TLS validation overrides;<br>• hard-coded secrets;<br>• weak hashing or crypto;<br>• unsafe `UserDefaults`/plist handling of secrets;<br>• world-writable permissions;<br>• format strings in logging |
| AC-M11-14 | **Measured once** on a held-out set authored before the measurement by an isolated author: recall ≥ 90 % of planted conditions and zero findings on hardened twins. Semgrep's Swift support level is recorded; anything it cannot express is listed as NOT TESTED |

### C5: Native macOS runtime assessment (G-01, G-04)

| Criterion | Measure |
|---|---|
| AC-M11-15 | **`safe dynamic` accepts `macos_native` environments only at isolation I3.** Each session uses a fresh clone of the owner-provisioned golden image, verifies isolation inside the guest before the artifact is copied in, and has verified cleanup. Refusal below I3 is tested |
| AC-M11-16 | **Typed native operations** (no free-form shell):<br>• install the signed artifact;<br>• launch and terminate it through identity-validated process control;<br>• observe files written and their permissions;<br>• check symlink-following on declared paths;<br>• observe processes and launchd jobs (including a LaunchAgent the app installs);<br>• observe listening sockets and XPC/Mach services;<br>• run declared synthetic inputs (for example JSON settings files) and record crashes |
| AC-M11-17 | **A purpose-built synthetic native test app** (a menu-bar app with a LaunchAgent helper and an install script, as a vulnerable and hardened twin) yields runtime-confirmed findings for every planted condition and none on the hardened twin. Every run's evidence passes `safe verify`; no clone survives (sweep test) |
| AC-M11-18 | **Model-directed proposals** for web and native sessions go through the AI provider abstraction and the existing policy, approval and escalation controls. Validated with the fake and manual providers. AIDYN escalation tests pass unchanged. Live effectiveness is labelled not measured |

### C6: Operability and release (G-06, G-07, G-08, G-11, G-30; release)

| Criterion | Measure |
|---|---|
| AC-M11-19 | `safe backup create/verify/restore`: consistent while the service runs; restore round-trip verified by `safe verify` on every assessment. `safe assessment purge` is owner-only, quarantines (never `rm -rf`) and is audited |
| AC-M11-20 | **Keychain credential lookup**: the key is never written to the DB, logs, evidence or ledger (existing absence tests extended). The environment-variable path remains |
| AC-M11-21 | **Per-worker CPU-time and memory limits** with a reported stop (failure-injection test); idle CPU < 1 % and RSS < 300 MiB; event latency p95 < 1 s; crash reconciliation ≤ 10 s, all measured and recorded |
| AC-M11-22 | **Full validation passes:**<br>• local v6 validation, the fixture and metric suite still at its M8 thresholds, the self-assessment with 0 confirmed High/Critical, disclosure on history and artifacts, and the install check;<br>• one hosted CI run and a release rehearsal on the exact release candidate, with skips reported as skips;<br>• Dependabot alerts triaged, and dependencies refreshed within the two-week buffer |
| AC-M11-23 | **SAFE 1.1.0** is tagged per SemVer with a changelog after the owner's publication authorization. Provenance and SBOM attestations are verified, and the post-publication install check passes |

## 6. Dependencies and material risks

| Dependency or risk | Effect | Mitigation |
|---|---|---|
| I3 golden image and Tart (owner-provisioned 2026-12-04) | C5 cannot run without it. A macOS update may need a new image, and Setup Assistant needs the owner | Reuse the existing image; if it must be re-provisioned, it is the only interactive owner step, combined with the release checkpoint |
| Semgrep Swift support maturity | Some C4 patterns may be inexpressible | Record those as NOT TESTED; no custom parser |
| `sandbox-exec` deprecation | A future macOS could break scanner containment | The enforcement probe fails closed; alternatives documented; no 1.x redesign |
| No live inference (USD 0, no authorization) | Effectiveness of G-04, G-16 and G-17 with real models stays unmeasured | Honest labelling; optional G-45 |
| Evaluation independence | Fixtures are authored within one model family | Register measurements before running; isolated authors; no re-tuning after a miss |
| Scope creep and benchmark loops | Delay without value | Each criterion is measured once; misses are reported and dispositioned, not iterated |
| Hosted CI allowance | Release validation needs hosted runs | One run per release candidate; all iteration is local |
| Dependency buffer and open alerts | Release could carry known alerts | Existing triage kept; refresh within the buffer at C6 |
| Native runtime safety | Running target code | Only purpose-built synthetic apps, only inside I3 clones, isolation verified first |

## 7. Recommended release version

**1.1.0.** The completion work adds backward-compatible functionality:

- new commands: `ai billing`, `ai replan`, `target ai-permission`, `backup` and `assessment purge`;
- native runtime sessions;
- the Swift rule pack;
- deployment context.

It also fixes defects. Database migrations stay automatic and backed up. Existing configurations stay valid; new
fields default to the current behaviour. Release 2.0.0 is needed only if an incompatible change is unavoidable, and
none is planned. Separate patch releases are not recommended: the fixes ship together at the single completion
release, which keeps hosted CI and owner checkpoints to one.

## 8. Owner approval and amendments (2026-12-06)

The owner approved the required work items and AC-M11-01…23, amended as follows.

**Permanent scope boundary for M11.**
- Operational application assessments are not authorized. M10 stays suspended and M12 deferred.
- No operational application is assessed, inspected, remediated or modified.
- Private M10 evidence is preserved without further analysis. Calibration uses synthetic M8 records only.

**Scope decisions approved:**
- deferred: advanced native exploit validation (G-03), comprehensive fuzzing campaigns (G-05), additional live-model
  adversarial evaluation campaigns, native GUI automation (G-02), automated Claude Code live integration (G-42);
- declaration-assisted runtime discovery is the supported acceptance mode (G-21);
- platform scope stays macOS on Apple silicon (G-10);
- the Seatbelt and R-48 risk positions are unchanged (G-27, G-28);
- metered API spending stays disabled by default (G-43);
- release version 1.1.0.

Deferral never removes an existing control or regression test. The bounded synthetic malformed-input, parser
robustness, prompt-injection, authorization and policy-enforcement regression tests are retained and extended where
the new work touches them.

**C2 is a critical control stage.** Context planning, token estimation, manifest binding and financial
authorization are critical controls. In addition to AC-M11-06…10:

- **AC-M11-06a: partitioning before approval.** Units are sized on their complete serialized request, before the
  manifest can be approved:
  - system prompt, schema, instructions, context, delimiters and reserved upstream outputs;
  - an explicit output reservation;
  - an explicit safety margin.
- **AC-M11-07a: per-request enforcement.** Each request is checked immediately before it is sent:
  - its serialized content must belong to the approved manifest (hash binding);
  - its conservative input bound plus its output reservation must fit both the context limit and the remaining
    financial authorization;
  - otherwise the request is denied, fail closed.

  The statistical estimator criterion (AC-M11-07) supplements this check and never replaces it.
- **Honesty.** SAFE cannot establish exact provider token counts offline. Its counts are documented as conservative
  bounds, never as measurements. No external token-counting or inference request is made without the applicable
  authorization.
- **Recovery.** Recovery is never a silent retry. A changed plan requires a new manifest hash and a new approval
  bound to it.

**Reporting distinctions.** Every capability is reported in exactly one of these classes:

1. implemented and validated;
2. implemented, with offline or synthetic evidence only;
3. live-model effectiveness unmeasured;
4. accepted limitation;
5. explicitly deferred.

Offline validation is never presented as proof of live-model effectiveness.


## 9. Registered measurement for AC-M11-11 (written 2026-12-06, before any computation)

This registration is committed before the normalization code is run on the data. The threshold and method below are
not changed after the result is known; a miss is reported and dispositioned, not tuned.

- **Data:** the three recorded synthetic M8 Stage C runs of `svc-beta` (Deep, Fable 5.2, review prompt v2, identical
  configuration) — the same runs behind the preserved supported-finding Jaccard of 0.505. Only finding fields are used:
  path, start and end line, claimed and validated CWEs, category and status. No new inference.
- **Population:** findings with status `source_supported` or `model_corroborated` (the population of the 0.505 figure).
- **Normalization (per run):** each finding gets a weakness family from its CWEs through SAFE's fixed CWE-to-family
  table (unknown CWE: the CWE itself; no CWE: the normalized category). Findings of one run with the same path and
  family whose line ranges overlap or lie within 10 lines of each other are merged into one normalized finding.
- **Matching (per pair of runs):** one-to-one; two normalized findings match when path and family are equal and their
  line ranges overlap or lie within 10 lines; greedy by smallest line distance, ties by path order.
- **Metric:** matched / (|A| + |B| − matched) per pair, mean over the 3 pairs.
- **Threshold:** mean ≥ 0.80 → AC-M11-11 met for the measurement; otherwise NOT MET, reported as such.
- **Independence caveat (stated in advance):** the family table is written by the implementer from CWE definitions
  without looking at the svc-beta findings; the data was produced by one model family.
- **Result (computed once after the registration commit `61b22ac`, 2026-12-06):** normalized sizes 13, 11 and 12
  (raw 14, 12, 13); matched 11, 12 and 11; pair Jaccard 0.846, 0.923 and 0.917; **mean 0.895 ≥ 0.80: MET**. Recorded
  in `tests/test_m11_c3.py` as a reproducibility check. Qualifications: one synthetic target and one model family; the
  normalization is bookkeeping for comparison and never evidence (a matched AI finding is not more true; an unmatched
  one is neither fixed nor new).

## 10. Registered measurement for AC-M11-14 (written 2026-12-06, before any run on the held-out set)

- **Data:** `tests/fixtures/swift_heldout_v1/`, written by an isolated test-author agent that did not see the rule pack,
  SAFE's sources or other fixtures, and committed before the rules are run on it. 29 planted conditions (19 Swift,
  10 Objective-C) in 11 vulnerable files; 12 hardened files.
- **Rules:** `src/safe_framework/scanners/rules/safe-swift-objc.yaml` as committed with this registration (developed
  only on SAFE's own development fixtures `tests/fixtures/swift_dev/`).
- **Detection:** a condition is detected when a rule of the same CWE reports a finding in the same file whose line
  range, widened by 2 lines on each side, contains the condition's line.
- **Thresholds (from AC-M11-14):** recall ≥ 90 % (at least 27 of 29) and zero findings on the hardened files.
- **One run.** Misses and hardened findings are reported as they are; the rules are not changed against this set. Any
  later rule change needs a new, separately authored held-out set.
- **Result (single run, 2026-12-06):** 26 of 29 conditions detected (recall 0.897) and 1 finding on a hardened file →
  **AC-M11-14 NOT MET** on both thresholds. Missed: one Swift CWE-377 condition, one Objective-C CWE-798 condition
  (SAFE has no Objective-C hard-coded-secret rule) and one Swift CWE-732 condition. The hardened finding is the Swift
  TLS rule matching a `URLCredential(trust:)` call made after the trust was evaluated (the rule is syntactic and
  cannot see the evaluation). Process note: the first invocation scanned no file at all (Semgrep's default ignore
  list skips `tests/` paths); the harness now scans a copy outside the repository and fails if nothing was scanned.
- **Owner decision 2026-12-07:** accepted as a documented limitation; the result above is preserved and no further
  calibration cycle is authorized.
  That invocation produced no measurement and changed nothing in the rules. The rules were not changed after the
  result; the misses are documented limitations, and any improvement needs a new, separately authored held-out set
  (owner decision at the release checkpoint).
