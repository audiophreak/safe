# M7 implementation: reporting, release governance, M6 completion, R-48, publication

Status: implemented and validated locally on synthetic data. **At the M7 acceptance gate.** Exact validation
results, bound to the committed tree, are in the PROJECT-STATUS.md ledger.

## 1. Owner-reported M6 disclosure failure

Root cause, remediation and verification are in [disclosure-failure-2026-12-03.md](disclosure-failure-2026-12-03.md).
In short, the failing gitleaks scan covered the whole working directory, including a git-ignored `.pyc`.
CPython had constant-folded a split-literal **synthetic** token into it. Claude Code's shell sets
`PYTHONDONTWRITEBYTECODE=1`, which is why only the owner's run produced the file.

Remediation:

- run-time `assemble()` for synthetic fixture tokens;
- a compiled-constant check;
- four explicit gitleaks scopes;
- no exclusions.

## 2. Persistent script-output standard

`tools/runlog.py` and `tools/runlog.sh` are described in [development.md](development.md#script-output-standard).
Every owner-executed script writes to `~/SecurityAssessments/planning/validation-logs/<name>-<UTC>-<id>/`:

- a private `full.log`;
- a redacted `upload-safe-report.txt` (the file to upload);
- `summary.json`.

They are created with 0700/0600 permissions. The script's exit status is preserved, interruptions are
recorded, redaction is tested, and the start and end Git state is bound to the run. The
`~/Claude/safe-m1…m6` scripts were retrofitted; `~/Claude/safe-m7-validate.sh` is the consolidated M7 script.

## 3. Publication

[`audiophreak/safe`](https://github.com/audiophreak/safe) is public.

- **Pre-publication review:** full-history disclosure and gitleaks checks, refs, deleted files, commit
  identities, file types, licensing, workflow pins and permissions.
- **Repository settings:**
  - Actions limited to GitHub-owned actions, with a read-only default token;
  - secret scanning, push protection, Dependabot alerts and private vulnerability reporting on.
- The README states that SAFE is under development.

Hosted CI is recorded separately from macOS validation (§9).

## 4. Reporting (ADR-0029, [reporting.md](reporting.md))

- **Formats:** one canonical `safe-report/1` document, validated against its JSON Schema, rendered as JSON,
  SARIF 2.1.0 (validated against the official schema), Markdown, HTML and CSV.
- **Evidence classes:** six, mapped only from engine statuses.
- **Coverage:** explicit denominators; synthetic catalogs never count.
- **Profiles:** private and shareable.
- **Exports:** local-only with a SHA-256 manifest; `safe verify` detects tampering.
- **Hostile content:** inert in every format, including CSV formula injection.

## 5. Release governance (ADR-0030, [release-governance.md](release-governance.md))

- **Gate:** deterministic, versioned policy with documented precedence and 26 scripted scenarios.
- **Risk acceptance:** all fields required; bound to the target version; expiry, review and revocation;
  never changes findings or controls.
- **Dispositions:** with history.
- **Remediation verification:** passes only with passing re-test evidence on a changed version.
- **Owner-only writes:** CLI, or a console session with CSRF and typed confirmations; never the CLI bearer
  token through the API, never models.
- **Audit:** hash-chained, append-only.

## 6. M6 completion

| Item | Result |
|---|---|
| UI-11 | Multi-target groups: one linked assessment per target, with a role |
| UI-13 | Per-discipline selection, recorded and fingerprinted; deselected disciplines are NOT TESTED (excluded by the owner) |
| UI-15 | Model, provider and reasoning preferences editable and validated; providers are never enabled from the browser |
| Settings | A validated, owner-editable subset |
| UI-18 | Scope panel: ceilings, effective policy, P5 rules, production restriction, expiry countdown |
| UI-08 | Reports & release page and Risk & remediation page |
| AC-M6-05 | Scripted stall and runner-crash indicators, tested in the browser |
| AC-M6-06 | State × control matrix tested in the browser |

A defect found by the matrix test turned out to be a test-label mismatch, not a product defect.

## 7. Runtime isolation

- **R-48 (ADR-0031).** SAFE's HTTP client reaches the relay through a private Unix socket that admits only
  the SAFE process's PID. The DevTools relay is token-checked TCP that refuses `Origin` and non-loopback
  `Host`. Connections are bounded and the destination is fixed. The residual (same-user process with
  debugging or injection rights over SAFE) awaits the owner's decision; it is **not** accepted.
- **ZAP.** Authorized active scanning against the synthetic replica is verified
  (`test_zap_baseline_and_active_scan_in_the_isolated_replica`, P3); refusal under P2 stays tested.
- **R-44.** The mitigation and its tests are unchanged.

## 8. Git-history secret scanning (ADR-0032)

- **History view:** built by SAFE with hardened object-database plumbing only.
- **Scanning:** the sandboxed `gitleaks-history` adapter.
- **Hostile-repository test:** malicious fsmonitor, hooks, external diff, textconv, filters and pager execute
  nothing.
- **Real-scanner test:** a secret removed from the current tree is found in history.
- **Race fix:** the secrets phase now runs its units one at a time in static mode, because the gitleaks
  hard-link view raced a concurrent unit's snapshot verification. The race was found by the new test.

**Container and IaC coverage, reassessed:** TOOL-05 is **not met**.

- The Syft SBOM is not matched to vulnerabilities.
- There is no image scanning and there are no IaC rules.

Recorded with a plan in requirements-traceability and known-limitations.

## 9. Hosted CI and Linux

The first hosted run, on the published M6 commit `bf529ba`, failed. These defects are recorded separately
from the macOS validation:

- `mypy` reported a Darwin-only branch as unreachable on Linux;
- Linux: tests that need the macOS scanner sandbox errored instead of skipping;
- Linux: the self-test refused a private home under `/tmp`;
- macOS runners: `safe dynamic start` required Docker even for staging targets (a product defect: Docker is
  now optional except for isolated replicas);
- second run: the disclosure checker treated the hosted runner account name `runner`, a common word in
  SAFE's code, as a personal identifier (now excluded as a generic account; regression test);
- `test_escaped_descendant_is_tracked_and_terminated` failed intermittently on hosted runners. It first
  looked like a timing flake, but failure diagnostics added in M7 showed a **real supervision defect**: a
  descendant seen inside the worker's group that later calls `setsid` was never re-checked. The fix re-checks
  known descendants, and a deterministic regression fault (`escape_descendant_late`) covers it.

All were fixed in M7:

- portable platform checks (`mypy --platform linux` passes locally);
- honest skips with reasons;
- optional Docker for staging and production sessions.

The result of the M7 hosted run is in the ledger. **Linux is not a supported platform:** it lacks the scanner
sandbox, so sandbox-dependent tests are skipped there and recorded as skipped.

## 10. Acceptance criteria

See [acceptance-criteria.md](acceptance-criteria.md), sections M6 and M7.

| Criterion | Status |
|---|---|
| AC-M7-01…09 | Met (local, synthetic data) |
| AC-M6-01/04/05/06/08 | Met (local); AC-M6-01 excludes UI-02 and the WCAG audit |
| AC-M6-07 | Owner-accepted |

## 11. Outstanding release obligations (unchanged unless stated)

- AC-M3-11: independent review of the 46 SAFE-authored controls.
- AC-M4-01 (live provider) and AC-M4-08 (real-model recall).
- D3/D5: account, billing and integration policy.
- Native macOS GUI and VM validation (AC-M5-06/17).
- R-48 residual disposition.
- Long-term static scanner containment (Seatbelt deprecation).
- Accessibility validation (WCAG).
- Hosted CI on every supported platform and any Linux claim.
- TOOL-05: container and IaC vulnerability coverage.
- Third-party notices for the console bundle before wheel distribution.
- Independent M8 security assessment.
