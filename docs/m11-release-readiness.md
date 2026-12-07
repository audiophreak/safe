# M11 — v1.1.0 release readiness (framework completion)

*Status: **accepted by the owner 2026-12-07; v1.1.0 published and verified 2026-12-07** (§7). M11 is closed; SAFE is
in maintenance only.*

## Release candidate

- Version **1.1.0**, database schema 9 (automatic migration with backup).
- Release-candidate commit **`a9ec49b`** (`a9ec49b012fe676bc9ec066d31b3345e189e338b`) on `origin/main`. Later commits
  on `main` may change only release records (`docs/`, `PROJECT-STATUS.md`, `CHANGELOG.md`); the publication script
  enforces this and tags the RC commit itself.
- Developed and validated with synthetic fixtures, purpose-built test applications and isolated environments only.
  No operational application was assessed. Additional AI expenditure: USD 0. No live inference.

## 1. M11 acceptance matrix

Classes: **V** implemented and validated · **S** implemented, offline/synthetic evidence only · **L** live-model
effectiveness unmeasured · **A** accepted limitation · **D** deferred.

| Criterion | Result | Evidence |
|---|---|---|
| AC-M11-01 defects found in M10 have regression tests | **Met** (V) | `tests/test_m11_c1.py`, `tests/test_m11_c2.py` (provider status, redaction path, AI permission, installation pin, work-unit sizing, token bound) |
| AC-M11-02 provider status never "ready" without authorization | **Met** (V) | billing states tested for every state; validation honesty check |
| AC-M11-03 owner-only billing and AI-permission commands, audited, revocation effective | **Met** (V) | `safe ai billing`, `safe target ai-permission`; governance import boundary unchanged |
| AC-M11-04 installation works with an older Python present | **Met** (V) | documented `--python 3.14`; install check uses it with `/usr/bin/python3` (3.9) first on PATH. The original failure could not be reproduced in a clean home (recorded) |
| AC-M11-05 documentation reconciled | **Met** (V) | `tools/doc_status_check.py`: 0 problems; traceability, known limitations, PROJECT-STATUS rows and manual updated |
| AC-M11-06/06a plans sized on complete requests before approval | **Met** (S) | a synthetic repository shaped like the field failure: the 1.0.0 partitioning yields a request above the hard limit; the M11 plan does not, and runs with no size refusal |
| AC-M11-07 conservative token estimate | **Met** (S) | 57/57 recorded synthetic requests covered by the bound; documented as a bound, never a count |
| AC-M11-07a per-request enforcement, fail closed | **Met** (S) | send-time bound, context window and output reservation, tampered-unit and changed-limit tests (nothing sent) |
| AC-M11-08 unreviewed coverage explicit | **Met** (S) | `safe ai coverage`; coverage lines in session limitations and every report format |
| AC-M11-09 owner-approved recovery, no silent retries | **Met** (S) | replan for denied, refused and truncated units; new manifest and approval required |
| AC-M11-10 manifest binding | **Met** (S) | requests outside the approved manifest refused; included-credit records bound to the session manifest (legacy M8 evaluation records documented) |
| AC-M11-11 AI finding identities, registered measurement ≥ 0.80 | **Met** (S, L) | registered before computing (`61b22ac`); mean Jaccard 0.895 on three recorded synthetic runs |
| AC-M11-12 deployment context | **Met** (S, L) | deterministic tests per dimension; rubric and contextual scanner severity; accuracy with a live model unmeasured |
| AC-M11-13 Swift/Objective-C rule pack, ten classes | **Met** (V) | development fixtures: every class detected, hardened twins clean |
| AC-M11-14 held-out recall ≥ 90 %, zero hardened findings | **NOT MET — accepted as a documented limitation** (A; owner decision 2026-12-07) | registered before the run (`e515ca5`); 26/29 (89.7 %) and 1 hardened finding; not tuned afterwards; the original result is preserved and no further calibration cycle is authorized |
| AC-M11-15 native sessions only at I3 | **Met** (V) | refusal below I3 or non-disposable; isolation verified in the guest before copy-in |
| AC-M11-16 typed native operations | **Met** (V) | fixed argument lists only (tested); no shell in the guest |
| AC-M11-17 synthetic menu-bar app, vulnerable and hardened | **Met** (V) | real I3 VM: 6/6 planted conditions confirmed, none on the hardened twin, clones verified absent (`tools/m11_native.py`) |
| AC-M11-18 model-directed proposals through the AI provider abstraction | **NOT DELIVERED — deferred** (D; owner decision 2026-12-07) | see §2; limitation in `docs/known-limitations.md` |
| AC-M11-19 backup, verify, restore, purge | **Met** (V) | round trip with tamper detection, quarantine instead of deletion, audit |
| AC-M11-20 Keychain credential lookup | **Met** (V, already in M8) | `test_m8_ai_live_prep`; gap G-07 was a mis-assessment |
| AC-M11-21 resource limits and NFR measurements | **Met** (V) | scanner memory limit; on the RC: NFR-01 idle CPU 0.198 % / RSS 92.9 MiB, NFR-02 p95 0.487 s (100/100 delivered), NFR-03 reconciled 0.786 s after restart |
| AC-M11-22 full validation on the RC | **Met** (V) | §3: consolidated validation PASS, clean-home install PASS, hosted CI and release rehearsal SUCCESS, all on `a9ec49b` |
| AC-M11-23 release tagged after authorization | **Met** (V): authorized 2026-12-07; published and verified 2026-12-07 | §7 |

## 2. Owner decisions (2026-12-07)

1. **AC-M11-14 (not met).** Options: (a) accept as a documented limitation for 1.1.0 (the pack still adds coverage
   where there was none); (b) authorize one improvement cycle measured on a **new**, separately authored held-out set.
   Recommendation: (a), with (b) as maintenance work.
   **Decision: (a).** The NOT MET result (26/29, one hardened-target finding) is preserved; no further calibration
   cycle.
2. **AC-M11-18 (not delivered).** Without authorized live inference the provider route can be exercised only with
   the deterministic stub, which shows nothing beyond the existing synthetic provider. Recommendation: defer with the
   live-model campaigns. **Decision: deferred**; the NOT DELIVERED status is preserved.
3. **Validation qualifications accepted.** The new AI controls are validated offline with synthetic evidence only;
   their live-model effectiveness is unmeasured.
4. **Dependency risk dispositions** and the remediation schedule are retained (§4).

## 3. Validation on the release candidate

All results below are for commit `a9ec49b`. Skipped tests are environment-dependent and are **not** counted as passes.

### 3.1 Consolidated local validation (`safe-m11-validate`, run `20261207T025728Z`) — PASS

| Check | Result |
|---|---|
| ruff, format, mypy --strict, console lint and unit tests | pass |
| macOS Seatbelt enforcement | PASS |
| pytest (full suite, Docker, scanners, browser, real tools) | 1271 total: **1268 passed, 0 failed, 0 errors, 3 skipped**; coverage 86.2 % |
| Deterministic evaluation (static held-out v1 / v2) | recall 22/22 and 7/7; precision of suspected 0.861 / 0.963; hardened fixtures: 0 confirmed High/Critical |
| Runtime held-out v1 | 10/12 confirmed (target met); confirmed-vulnerability precision 10/10 |
| Console accessibility | axe: 48 pages, 0 violations; keyboard: 24 pages |
| Disclosure (tree, compiled constants, workspace, full history, built artifacts; gitleaks) | PASS |
| Reproducible build | PASS (two independent builds identical) |
| Release dry run (install, defaults, doctor, upgrade from 1.0.0 state with migration backup, rollback refusal and restore, SBOM, provenance) | 0 failures; published nothing |
| Real I3 macOS VM: native runtime exercise (AC-M11-17) | PASS: 6/6 planted conditions on the vulnerable build, none on the hardened twin, clones verified removed |
| NFR-01…03 (AC-M11-21) | all met (values in §1) |
| Documentation status consistency (AC-M11-05) | 0 problems |
| Evaluation report and confirmed-set consistency | regenerated from this run; statuses unchanged from the M8 closure |
| SAFE self-assessment of this commit | integrity verified; release decision INSUFFICIENT EVIDENCE (expected: suspected findings are not adjudicated) |
| Leftover processes and SAFE-labelled Docker objects | none |

Two earlier runs on the way to this result are recorded, not hidden:

- Run `20261207T000118Z` (commit `81d6a2f`) failed at the evaluation-report step: `list_ai_findings` raised on the
  preserved, unmigrated M8 evaluation stores (pre-V9 schema, no `identity_key`). Fixed in `a9ec49b` with a regression
  test that builds a real V8 schema; every earlier step of that run had passed.
- Run `20261207T012847Z` (commit `a9ec49b`) passed every step but the final leftover check: two Docker images from a
  regression run interrupted during development (created before the run; labelled with a pytest temporary home's
  install id, not the owner's) were still present. They were removed by exact image id; the third run above is clean.

### 3.2 Clean-home installation check (`safe-m9-install-check`, run `20261207T025634Z`) — PASS

Manual builds in strict mode and generated references are current; a wheel from `git archive` of the RC installs into
an empty temporary home with `/usr/bin/python3` 3.9 first on `PATH`; self-test PASS; scanners and data installed and
verified; quick static assessment completes and verifies; the service starts; the manual's uninstall procedure removes
the command, state and evidence directories with 0 processes and 0 launch agents left.

### 3.3 Hosted CI and release rehearsal

| Run | Result |
|---|---|
| CI `47729338372` (workflow_dispatch, `a9ec49b`) | **success**: quality (lint, format, mypy, full-history disclosure with gitleaks) pass; release dry run (macOS) pass; macOS 3.13 and 3.14: 1170 passed, 101 skipped each; Ubuntu 3.13 and 3.14: 1067 passed, 204 skipped each (Linux experimental); 0 failed |
| Release `47729340657` (workflow_dispatch rehearsal, `a9ec49b`) | **success**: build, SBOM (33 Python libraries, 136 console build packages) and provenance; draft release skipped by design (rehearsal) |

### 3.4 Artifacts

| Artifact | SHA-256 |
|---|---|
| `safe_assessment_framework-1.1.0-py3-none-any.whl` | `e4edb595b98b5b7180669229d28f75c228dcc65e57c30429ed072e5858c5064b` |
| `safe_assessment_framework-1.1.0.tar.gz` | `1972353d27becc454fa5ce66e49479743db2bf2286dec10aca7eccc7e4b4a999` |
| `SHA256SUMS` | `6969cc68d17b6fcecf235bd3b9f01784dffd71712a76795eb04d0d5e9eaec6ff` |

The wheel and `SHA256SUMS` built locally and on the hosted macOS runner are byte-identical. Signed provenance and SBOM
attestations are created only by the tag-triggered release workflow, after authorization.

## 4. Dependency risk dispositions

The 14 open Dependabot alerts are unchanged and triaged in `docs/dependency-alert-triage.md`; none of their fixes is
eligible yet under the two-week release-age buffer (earliest 2026-12-12). No disposition was dismissed.

## 5. Recommendation

**CONDITIONAL GO for v1.1.0**: the condition is the owner's acceptance of the two items in §2.

- Every required gap is resolved or carried as a documented, owner-decided item; every other M11 criterion is met,
  and the release candidate passed local consolidated validation, the clean-home install check, hosted CI and the
  release rehearsal with reproducible artifacts.
- Without the §2 decisions the recommendation is **NO-GO**: AC-M11-14 is not met and AC-M11-18 is not delivered.
- Classes: live-model effectiveness of the new AI controls remains **unmeasured** (no live inference in M11, USD 0);
  their enforcement is validated offline. Deferred capabilities stay deferred (framework completion plan §8).
- Publication: `bash ~/Claude/safe-m11-publish.sh a9ec49b` after explicit authorization (typed confirmation
  `PUBLISH v1.1.0 a9ec49b012fe`); see §6.

**Owner decision 2026-12-07:** results accepted with the decisions in §2; RC `a9ec49b012fe` approved for publication.

## 6. Publication procedure (owner-run)

`bash ~/Claude/safe-m11-publish.sh a9ec49b`, run by the owner in a terminal (as for v1.0.0). Steps:

0. Preconditions: the RC is on `origin/main`; only `docs/`, `PROJECT-STATUS.md` and `CHANGELOG.md` changed after it;
   version 1.1.0; tag `v1.1.0` absent locally and on GitHub; `gh` signed in.
1. Typed confirmation `PUBLISH v1.1.0 a9ec49b012fe`; nothing happens without it.
2. Annotated tag `v1.1.0` on the RC, pushed (public; starts `ci.yml` and `release.yml`).
3. Waits for both workflows; `release.yml` builds, creates and verifies signed build-provenance and SBOM attestations
   and creates a **draft** release.
4. Downloads the draft and verifies `SHA256SUMS`, both attestations and the expected file set.
5. **Publishes the draft automatically** (`gh release edit --draft=false --latest`) once step 4 passes; there is no
   separate manual publication step.
6. Checks that the public download equals the verified file and runs a clean-home install of the published wheel.

It stops at the first failure and never deletes a tag or release: a failure after step 2 leaves the tag (and any
draft) in place for an owner decision; nothing is public as a release before step 5. (Correction: an earlier draft
of §5 said making the draft public was a separate step; the script does it as step 5 after verification.)

## 7. Publication record (2026-12-07)

Run by the owner with `safe-m11-publish.sh` (run `safe-m11-publish-20261207T044836Z-e10bd2`): **COMPLETE, SAFE v1.1.0
published and verified.**

| Step | Result |
|---|---|
| Preconditions | RC `a9ec49b012fe676bc9ec066d31b3345e189e338b`; no files outside the release records changed after it; version 1.1.0 |
| Tag | annotated `v1.1.0` on `a9ec49b` |
| Tagged CI `47751864806` | success |
| Tagged release workflow `47751864831` | success: build, signed build-provenance and SBOM attestations, attestation verification, draft release |
| Draft verification | `SHA256SUMS`, both attestations and the expected file set: PASS |
| Publication | https://github.com/audiophreak/safe/releases/tag/v1.1.0 (not a draft, not a pre-release; marked latest) |
| Post-publication | public download equals the verified file: PASS; clean-home install of the published wheel (Python 3.9 first on `PATH`): self-test PASS, quick assessment, verify, service, uninstall, 0 processes and 0 launch agents left |

Published files: the wheel, the source distribution, `safe-assessment-framework.cdx.json` (SBOM),
`build-provenance-unsigned.json` and `SHA256SUMS`. The release and tag are not modified after publication.

**M11 closed 2026-12-07.** SAFE is complete within its accepted scope and moves to maintenance only (§2 decisions,
accepted limitations, historical evaluation results and dependency risk dispositions preserved unchanged).
