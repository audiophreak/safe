# M9 — v1.0.0 release readiness

Status: **published 2026-12-06.** The owner authorized publication (AC-M9-06), and `v1.0.0` was tagged on `1659913`, attested,
verified and published (https://github.com/audiophreak/safe/releases/tag/v1.0.0). This document records the state before
publication; the publication results are in the PROJECT-STATUS ledger. M9 is closed.

## Release candidate

| Item | Value |
|---|---|
| Version | `1.0.0` (`pyproject.toml`; `safe --version`) |
| Release-candidate commit | `1659913906fb6019abc6d288f0117733aebdb415` (on `main`). The tag goes on this exact commit; later commits on `main` may change only release records (`docs/`, `PROJECT-STATUS.md`, `CHANGELOG.md`) |
| Wheel (local reproducible build) | `safe_assessment_framework-1.0.0-py3-none-any.whl`, SHA-256 `b62ae6b8fd78cb8729e2b62c9649b09342f33b368ca5227ed34f1e77bfcf69d2` (identical in the release dry run's two builds and the install check's separate build) |
| Source distribution (local) | `safe_assessment_framework-1.0.0.tar.gz`, SHA-256 `00a385cbca8e60ce878b38955122f0aa4766db0ae7955426b55b2a9e4745648c` |
| Release files | wheel, sdist, `safe-assessment-framework.cdx.json` (CycloneDX SBOM), `build-provenance-unsigned.json` (SAFE's local build record), `SHA256SUMS`; on the tag, signed build-provenance and SBOM attestations stored with GitHub |
| AI expenditure in M9 | USD 0; no live inference |

## M9 acceptance matrix

| ID | Criterion | Status | Evidence |
|---|---|---|---|
| AC-M9-01 | Manual builds with Zensical without warnings; all chapters present | **Met** | `zensical build --strict` exit 0 (local install check; hosted CI quality job). Every roadmap chapter is present and in the navigation; generated CLI and configuration references match the code (`tools/gen_manual_reference.py --check`); every documented `safe` command and option resolves, YAML examples validate against the configuration model, internal links and anchors resolve, and the limitation statements are present (`tests/test_m9_manual.py`) |
| AC-M9-02 | Fresh-machine install → `safe doctor` → Quick assessment following only the manual | **Met with a qualification** | `tools/release_install_check.py`: the RC wheel installed with `uv tool install` into a new, empty temporary home with a minimal environment; doctor, init, self-test, scanner installation (6 tools, 4 data sets), one catalog imported over HTTPS and verified, a quick static assessment of a synthetic fixture (`COMPLETED_WITH_LIMITATIONS`, 7 findings), findings, scanner runs, report, gate evaluation, `safe verify`, service start and stop. **Qualification:** run in a clean temporary home on the development Mac, not in a separate macOS user account or a separate machine |
| AC-M9-03 | Public-release check passes on history and release artifacts | **Met** | `tools/public_release_check.py`: tree, compiled constants, full history, commit metadata and gitleaks (v6 validation, hosted CI quality job); built artifacts (local release dry run and the hosted release rehearsal) |
| AC-M9-04 | Release workflow produces wheel, SHA256SUMS, CycloneDX SBOM and verified provenance attestation | **Met for the build; attestations pending the tag** | `.github/workflows/release.yml` rehearsal (`workflow_dispatch`) on the RC produced and uploaded every release file. Signed build-provenance and SBOM attestations are created and verified with `gh attestation verify` only for a `v*` tag push, which needs AC-M9-06; the publication procedure verifies them again before anything is public |
| AC-M9-05 | Upgrade from a pre-release DB and uninstall procedures tested | **Met** | Release dry run: upgrade from the pre-release build (`bf529ba`) with automatic backup, state preserved, verify and self-test pass, the old build refuses the newer database, restoring the backup works. Install check: the manual's uninstall leaves no command, data directory, SAFE process or launch agent |
| AC-M9-06 | Owner authorization to publish recorded | **Pending** | Owner decision |

## Validation on the release candidate

| Check | Run | Result |
|---|---|---|
| Consolidated validation v6 | `safe-m8-validate-20261206T181603Z-928af1` | **PASS** (5071 s). ruff, format and `mypy --strict` clean; console lint, types and tests; pytest 1,203 collected: 1,202 passed, 0 failed, 1 skipped (`tests/test_m8_macos_vm.py` needs `SAFE_VM_TESTS=1`; the real-VM exercise ran separately in the same validation and passed); sandbox enforcement probe; disclosure check over history and artifacts; installation self-test; console start/stop; release dry run; M8 evaluation report regenerated with unchanged results; no leftovers |
| Release dry run (inside v6) | same | **PASS**, 0 failures: reproducible double build, contents and disclosure, `SHA256SUMS`, clean install and self-test, secure defaults (loopback bind, live AI disabled, USD 0 metered, 0700/0600 permissions), upgrade from `bf529ba` and rollback, SBOM (33 Python libraries, 136 console build packages), local provenance record |
| Install check | `safe-m9-install-check-20261206T181502Z-512eda` | **PASS**: manual strict build, references current, clean-home install, quick assessment and uninstall |
| SAFE self-assessment (Standard, deterministic) | inside v6 | `COMPLETED_WITH_LIMITATIONS`; 0 confirmed High/Critical (source-confirmed: 2 low, 1 medium control observations, unchanged). Suspected High rose from 224 to 228: four Semgrep audit-pattern matches in the new release tooling (`subprocess.run` with argument lists and no shell, in `tools/release_install_check.py` and `tests/test_m9_manual.py`; one fixed `time.sleep`). Triaged as not vulnerabilities. Gate `INSUFFICIENT EVIDENCE` (as before; static only) |
| Hosted CI and release rehearsal | 47692993694, 47692996219 | **success** (below) |

## Hosted CI (on the RC, 2026-12-06)

| Workflow | Run | Result |
|---|---|---|
| CI (`ci.yml`, dispatch) | 47692993694 | **success, 6/6 jobs.** Quality: ruff, format, `mypy --strict`, the strict manual build, generated references, and the disclosure check over history. Tests: macOS 3.13 and 3.14, 1,107 passed and 96 skipped each; Ubuntu 3.13 and 3.14, 1,013 passed and 190 skipped each. Skips are environment-dependent (Docker replicas, browser/ZAP images, the VM, real scanners) and are **not** counted as passed; those paths are covered by the local v6 validation. Release dry run job: success |
| Release rehearsal (`release.yml`, dispatch) | 47692996219 | **success.** build: disclosure check over history, `release_dryrun.py` with reproducible build PASS and 0 failures, files uploaded. draft-release: skipped by design, since it runs only for tags. No attestation, tag or release was created |

The rehearsal's files verify against their `SHA256SUMS`. The hosted wheel and sdist are **byte-identical** to the
local builds (`b62ae6b8…69d2`, `00a385cb…648c`), so the build is reproducible across environments. The SBOM is
CycloneDX 1.7 with 1,817 components. The unsigned provenance record names the RC and says `published: false`.

## SBOM and provenance

- **SBOM:** CycloneDX JSON generated by the pinned, checksum-verified Syft over the installed Python environment,
  plus the console build packages. It ships as a release file and, on the tag, is attested to the wheel
  (`actions/attest-sbom`, predicate `https://cyclonedx.org/bom`).
- **Provenance:** on the tag, `actions/attest-build-provenance` signs SLSA build provenance for the wheel and sdist
  through GitHub's Sigstore integration. The workflow verifies both attestations with
  `gh attestation verify --signer-workflow <repo>/.github/workflows/release.yml` before it creates the draft
  release. `build-provenance-unsigned.json` is SAFE's own unsigned build record and is not a substitute.
- **Status:** the attestation steps are pinned to full commit SHAs and have not run yet, because they need the tag.
  If they fail, nothing is published: the release stays a draft, and the tag stays for an owner decision.

## Known limitations and accepted residual risks

The user-facing statement is [the manual's limitations chapter](manual/limitations.md); the full register is
[known-limitations.md](known-limitations.md). These are carried into v1.0.0 unchanged:

- **Severity calibration.** Final AI severity on the independent set was 22/31 exact (71.0 %) and 31/31 within one
  level. That meets the threshold by one item, with over-rating more common than under-rating; set B (16/34) and the
  original scanner severity measurement are preserved as not met.
- **AI reproducibility.** The confirmed-set metric is undefined for AI findings, and AI inventories vary between
  runs. AI findings are hypotheses: never confirmed vulnerabilities, and no substitute for professional judgment.
- **Declaration-assisted runtime validation.** 17/19 runtime validation needs replica declarations.
- **ASVS mapping.** 29/30 on the independent set covers grounded mappings only. Unsupported selections are rejected.
- **Provider refusals and incomplete AI phases.** These are reported as limitations, never as clean results (Stage E:
  1 refusal and 1 truncated response in 14 requests).
- **Dynamic testing scope.** One allowlisted base image and deterministic proposals. Native macOS runtime testing and
  automated Claude Code are not in v1.0.0.
- **Platform.** macOS on Apple silicon only.
- **Dependency risk dispositions, remediation issues and the two-week release-age buffer** are unchanged
  (`exclude-newer = 2026-11-17`). 14 Dependabot alerts are open, and none is dismissed. Two of them (#13 `cross-spawn`,
  #14 `minimatch`) were raised on 2026-12-06 against the same development-only console packages; they are triaged in
  [dependency-alert-triage.md](dependency-alert-triage.md) under the existing analysis (not shipped; fixes eligible
  on 2026-12-12 and 2026-12-14).
- **Release residual risks:**
  - the attestation steps are first exercised on the tag;
  - the fresh install was not repeated in a separate macOS user account;
  - the metered API billing path was never exercised live.

## Publication procedure (after the owner's authorization only)

The owner runs `bash ~/Claude/safe-m9-publish.sh 1659913906fb` from a clean checkout. It writes its own runlog with
an upload-safe report and stops at the first failure. It never deletes a tag or a release.

1. **Preconditions.** The RC is on `origin/main`, and only release records changed after it. The version is
   `1.0.0`. `v1.0.0` exists neither locally nor on GitHub. The GitHub CLI is signed in.
2. **Typed confirmation.** `PUBLISH v1.0.0 <first 12 characters of the RC>`.
3. **Tag.** An annotated tag `v1.0.0` is created on the RC and pushed. This starts `ci.yml` and `release.yml`.
4. **Hosted runs.** Both must succeed. `release.yml` builds, attests, verifies the attestations and creates a
   **draft** release.
5. **Draft verification.** The draft's files are downloaded; `shasum -a 256 -c SHA256SUMS` passes, both
   attestations verify, and the expected file set is present.
6. **Publish.** `gh release edit v1.0.0 --draft=false --latest`.
7. **After publication.** The public download is identical to the verified draft file, and a clean-home install
   check of the published wheel passes.

A failure before step 3 changes nothing. A failure between steps 3 and 5 leaves the tag and, at most, an unpublished
draft, for an owner decision. A failure at step 7 is reported for an owner decision, since the release is public by
then.

## Recommendation

**GO for publication of v1.0.0 from `1659913`, subject to the owner's authorization (AC-M9-06), with these
qualifications:**

- AC-M9-02 was validated in a clean temporary home on the development Mac, not in a separate user account.
- AC-M9-04's signed attestations are created and verified for the first time on the tag. A failure there stops the
  procedure before anything is public.
- The limitations above are carried into v1.0.0 and are stated in the release notes and the manual.

No release-blocking regression was found. No M8 criterion was reopened.
