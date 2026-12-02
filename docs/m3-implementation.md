# M3 implementation — deterministic scanner integration

Status: implemented and locally validated on 2026-12-02 with synthetic fixtures only. M3 stops at
its acceptance gate. Nothing in M3 runs AI inference, executes target code, tests a running system
or touches production. Every assessment keeps `security_verdict = NOT_ASSESSED`; gate policies and
verdicts arrive in M7.

## 1. What was built

| Area | Where | Content |
|---|---|---|
| Tool management | `scanners/toolchain.py`, `scanners/tools.yaml`, `safe tools list/install` | Committed manifest of official, version-pinned tools and data (SHA-256 from publisher checksum files or GitHub asset digests), HTTPS-only bounded downloads with per-hop redirect checks, archive extraction without links or path escapes, hash-locked Python virtual environments, receipts, discovery that re-hashes installed executables. See [scanner-inventory.md](scanner-inventory.md) |
| Containment | `scanners/sandbox.py`, `scanners/worker.py`, `scanners/execution.py` | Per-job deny-by-default Seatbelt profile; rlimits; output caps; random job token used to sweep escaped processes; run through M1 supervision. See [ADR-0020](adr/0020-scanner-containment.md) |
| Adapters | `scanners/adapters.py` | Gitleaks, OSV-Scanner (offline), Syft (CycloneDX 1.7), Semgrep CE (SAFE rules + pinned community rules), Bandit, ShellCheck, SAFE native checks (Info.plist, entitlements, code signatures, launchd, shell). Each declares supported target kinds, neutralizes target-controlled configuration and has an explicit exit-code table where failure is never clean |
| SAFE rules and checks | `scanners/rules/safe-macos-shell.yaml`, `scanners/native_checks.py` | 8 Semgrep rules and 22 native check identifiers used by the SAFE-authored baselines |
| Findings | `scanners/findings.py`, migration v4 | Kinds (scanner observation, source-confirmed, suspected vulnerability), stable fingerprints and `SAFE-…` ids, deduplication that keeps every observation, CWE validation against the pinned release (AC-M3-10), CVE references from the offline vulnerability record, CVSS 4.0 computed only from publisher-supplied vectors |
| Interoperability | `scanners/interop.py` | SARIF 2.1.0 export (validated against the official OASIS schema) and import (validated, observations only); CycloneDX 1.7 validation against the official schema (AC-M3-06) |
| Engine | `engine/planner.py`, `engine/runner.py`, `engine/controller.py` | `--static` mode; static plan per depth; scanner units run sandboxed through M1 supervision; snapshot hash verified before and after every scanner; raw outputs stored as evidence before normalization; findings committed atomically with the unit checkpoint |
| Targets (AC-M3-07) | `policy/targets.py`, `engine/snapshot.py` | `git_revision` (ref pinned to a commit; moved tags refused), `artifact` (file or bundle, content-tree SHA-256; changes refused), `container_image` (OCI layout tag → manifest digest; re-tags refused); identity re-verified at creation and immediately before execution (TGT-09) and every check recorded |
| Plans (AC-M3-08/09) | `safe plan`, `controller.plan_view` | Selected ∩ applicable capabilities shown before start; every other capability NOT TESTED with its reason; depth changes only which scanners run |
| Coverage (AC-M3-10/11) | `standards/assessment.py` | SAFE-authored baseline controls receive results from their checks: failing → FAIL; full-scope check passing → PASS with evidence; partial-scope check passing → PARTIALLY VERIFIED (never PASS) |
| CLI / API | `safe tools`, `safe plan`, `safe assess --static`, `safe target add --kind`, `safe findings list/export/import-sarif`, `safe scans list`; `GET /api/v1/tools`, `/assessments/{id}/scans`, `/assessments/{id}/findings` | See [cli-reference.md](cli-reference.md) and [local-api.md](local-api.md) |

## 2. Execution security (summary of ADR-0020)

- Every scanner runs under `/usr/bin/sandbox-exec` with a generated profile:
  - **Exec** is limited to the tool's own installation, the pinned interpreter for Python tools,
    and two single binaries, each allowed only for the job that needs it: `/usr/bin/uname` for
    Semgrep's engine and `/usr/bin/codesign` for SAFE's native checks.
  - **Read** is limited to the snapshot, rules, databases, the interpreter and its linked
    libraries, plus the listing of the snapshot's ancestor directories.
  - **Write** is limited to the job's output and scratch directories.
  - **Network**: none.
- The snapshot is read-only, and its manifest hash is verified before and after each scanner.
- Target-controlled configuration is ignored or removed from the scan input:
  - `.gitleaks.toml` and `.gitleaksignore`: the root ignore file is excluded from a hard-linked
    view, and `gitleaks:allow` comments are ignored.
  - `.semgrepignore` and `nosemgrep` comments.
  - `.shellcheckrc`, `osv-scanner.toml` and `.bandit` / `nosec`.
  - Home and XDG configuration: `HOME` points at scratch.
  - Target scripts and hooks cannot be executed (exec denied), and Git history is not read.
- Limits:
  - CPU seconds, largest file size, open files, size of the output directory, and wall time.
  - On wall-time expiry or cancellation, the job's process group is killed through validated
    identities.
  - Processes still carrying the job's random token after the tool ends are killed and reported.
- Verified by tests:
  - Denied: writing into the snapshot, reading outside the allowlist, TCP connects, DNS lookups,
    executing a shell, executing a target script.
  - Enforced: the file-size, CPU and wall-time limits.
  - The escaped-daemon sweep works.
  - Stopping during a real scan leaves no assessment-owned process.
- **Residual limitations:**
  - `sandbox-exec` is deprecated by Apple, although still supported.
  - File *metadata* is readable everywhere.
  - Memory is not capped.
  - A process that clears its environment and leaves its process group within one sweep interval
    is not found.
  - Kernel or sandbox escapes are out of scope.
  - SAFE does not claim complete worker termination in those cases. If Seatbelt is unavailable,
    scanners stay disabled and report `containment_unavailable`.

## 3. Fixture detection results (2026-12-02; synthetic fixtures only)

These measure SAFE on its own reference fixtures. They say nothing about detection rates on
other code.

| Fixture | Depth | Planted conditions | Detected | Notes |
|---|---|---|---|---|
| `m3-vulnerable` (Python, npm, shell, Swift, Info.plist, launchd, planted secrets; target-controlled suppression files present) | Quick | 33 (secrets 3, SCA 4, SAST 15, configuration 11) | **33 / 33** | Includes findings that the target's own `.gitleaksignore`, `.semgrepignore`, `.shellcheckrc`, `osv-scanner.toml` and `.bandit` would have hidden |
| `m3-hardened` (twin without the planted issues) | Standard | 0 expected | none of the 33 planted conditions reported | 6 measured false positives and fixture artifacts (pinned in the test): Semgrep `dangerous-subprocess-use` (list-argument `subprocess.run`) and `use-raise-for-status`; Bandit B404 and B603; ShellCheck SC1010; the fixture's exec-probe script lacks strict mode. OSV also reports genuine current advisories for the "safe" pinned versions `lodash 4.17.21` and `idna 3.10`. Those are not false positives |
| `VulnFixture.app` / `HardFixture.app` (ad-hoc signed) | Quick | 5 / 0 | 5 / 5; the hardened app passes all four | Neither can be notarized, and both report the missing stapled ticket |
| OCI image layout | Standard | SBOM | Syft catalogued the installed package | OSV-Scanner is `unsupported` for images (it needs a container runtime) |

## 4. Acceptance criteria → evidence

| AC | Evidence | Result |
|---|---|---|
| AC-M3-01 contract kit | `tests/test_m3_contract.py`: unsupported targets, non-zero exits, timeout, cancellation, truncated, oversized, invalid UTF-8 and HTML payloads, missing report, clean exit with findings in the report, escaped process | Pass |
| AC-M3-02 ground truth | `test_quick_depth_detects_all_deterministic_ground_truth` | Pass, 33/33 |
| AC-M3-03 reproducibility | `test_normalized_output_reproducible_across_three_runs` | Pass |
| AC-M3-04 missing tools | `test_missing_tools_mean_not_tested_and_limitations` | Pass |
| AC-M3-05 network consent | `test_network_disclosing_adapter_needs_consent`. Every shipped adapter runs offline, and the sandbox denies network | Pass (no shipped tool needs consent) |
| AC-M3-06 CycloneDX 1.7 | `test_sbom_validates_against_cyclonedx_1_7` (official schema, tag 1.7.2) | Pass |
| AC-M3-07 identities | `test_git_revision_identity_and_moved_tag_refused`, `test_artifact_identity_and_change_refused`, `test_container_image_identity_and_retag_refused`, `test_container_image_target`, `test_macos_app_artifact_checks` (signature facts) | Pass |
| AC-M3-08 capability plan | `test_capability_matrix_every_exclusion_has_a_reason` (all 14 capabilities × 3 target kinds) | Pass |
| AC-M3-09 depth = breadth | `test_depth_changes_breadth_only` | Pass |
| AC-M3-10 CWE validation | `test_cwe_classifications_validated_against_pinned_release`; end-to-end with the official CWE 5.0 pinned (36 claimed CWEs validated) | Pass |
| AC-M3-11 baseline mapping | `test_every_baseline_check_is_implemented_and_others_have_reasons`, `test_baseline_coverage_from_checks`; content review in [safe-baselines-review.md](safe-baselines-review.md) | Mapping passes. **Owner content review pending** (part of the AC) |

## 4a. Validation run (2026-12-02, `~/Claude/safe-m3-validate.sh`)

ruff, format and `mypy --strict` are clean (79 files), and the schemas are drift-free. All 6 tools and 4 data items were installed and verified. Test suite: **570 passed, 0 failed, 0 skipped**, including the 13 official-artifact tests, the 22 CVSS differential tests, the 75 always-on M3 tests and the 10 real-scanner tests. Branch coverage is 83 %, down from 88 % because the new scanner code paths are exercised partly through sandboxed subprocesses, which coverage does not measure. The wheel contents are complete, the disclosure check `--history` passes, the self-test passes, both CLI honesty checks exit 5, and no scanner processes are left over.

## 5. Deferred and not implemented (with gates)

| Item | Decision |
|---|---|
| Trivy | Evaluated, not integrated. On M3's targets it overlaps OSV-Scanner (SCA), Syft (SBOM) and Gitleaks (secrets). Its value is container OS-package scanning, which needs a large mutable database (~1 GiB unpacked). Revisit with the container profile in M5 |
| zizmor (GitHub Actions), pip-audit, npm audit | Deferred. pip-audit and npm audit send dependency lists to online services (per-target consent, AC-M3-05). zizmor has no published checksums. None is needed for the M3 ACs |
| Git history secret scanning | Not done. It would require executing `git` on the target repository. Snapshots are content-only |
| CodeQL | Optional; licence depends on the target. Not installed |
| OWASP ZAP, active testing | M5 |
| Xcode static analyzer (`xcodebuild analyze`) | Requires building the target (executing its build scripts). Deferred to an isolated build workspace (M5) |
| Container OS-package vulnerability matching | SBOM only in M3 |
| Findings → ASVS requirement results | No official mapping. ASVS requirements stay NOT TESTED in M3 (AI review M4, M7 reports) |
