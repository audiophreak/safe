# M8 SAFE self-assessment (AC-M8-04): method, counts and dispositions

This public summary contains counts and finding classes only. Finding details, evidence and the triage
record stay in the owner's private assessment directory, `~/SecurityAssessments/planning/m8-self-assessment/`,
and are never committed.

## Scope

- **Assessed:** SAFE's own repository at a pinned commit (`git_revision`, immutable snapshot), in an isolated
  SAFE home with synthetic data only.
- **Not assessed:** no other application.

## Method

SAFE's output is **not** the sole authority. Two independent methods were applied.

1. **SAFE static assessment:** Standard depth, all static disciplines, sandboxed deterministic scanners:
   - Semgrep, Bandit, ShellCheck, Gitleaks (tree and history);
   - OSV-Scanner with offline databases, `osv-os`, `semgrep-iac`;
   - SAFE native checks and Syft.

   Then the report, `safe verify` and the release decision under the default policy.
2. **Independent review**, not derived from SAFE's output:
   - **Manual trust-boundary review** of every place where untrusted input crosses into a privileged
     operation:
     - target paths and snapshots;
     - subprocess construction;
     - SQL construction;
     - console API inputs;
     - relay admission;
     - report rendering;
     - provider environment.
   - **Abuse-case tests run against the real engine:**
     - the M8 failure, authorization and gate-property campaigns;
     - the R-48 excluded conditions;
     - the console XSS and CSP suites;
     - the sandbox enforcement probe.
   - **Each scanner finding of High or Critical severity** was triaged by reading the code at the reported
     location.

## First run (commit `cadd6d9`, 2026-12-03)

| | Count |
|---|---|
| Findings | 2,188 |
| Source-confirmed low | 1 |
| Suspected critical | 1 |
| Suspected high | 201 |
| Suspected medium | 169 |
| Suspected low | 1,816 |
| Release decision | INSUFFICIENT EVIDENCE (no verified coverage of a policy baseline; expected for a static-only run) |
| Evidence integrity (`safe verify`) | verified |
| Scanner outcomes | all succeeded. Semgrep partial (one rule-parse error, reported). `osv-os` UNSUPPORTED (no OS image in the repository, correct) |

## Triage of High and Critical findings

| Class (count) | Disposition | Reason |
|---|---|---|
| Rule ids carry the local tools path, including the home directory and username (all Semgrep community findings) | **Confirmed defect: fixed and retested** | Privacy defect in SAFE's normalization: findings, SARIF and reports exposed a local path. `normalize_rule_id` keeps only the rule's own id. Unit test, plus an assertion over real-scanner output (`test_m8_detection_eval`) |
| Dependency advisory in the console build toolchain (1 critical) | Not applicable to SAFE's product; tracked (R-59) | Windows-only command injection in a build-time package. It is not part of the shipped console export. The fixed version is adopted after the two-week dependency buffer |
| SQL string construction (25) | False positive; hardened | Column names come from internal constants, and values are bound parameters. Defence in depth: `store.db.columns()` now validates every dynamic column name |
| Subprocess "command injection" (43) | False positive | Every call uses an argument list, never `shell=True` (project rule, test-enforced) |
| `time.sleep` left in code (40) | False positive | Deliberate backoff and poll intervals |
| Route functions "defined but never used" (≈ 30) | False positive | FastAPI registers them via decorators |
| Python 3.7 compatibility of `importlib.resources` (6) | False positive | SAFE requires Python ≥ 3.13 |
| XML parsing without `defusedxml` (2) | Accepted design (known limitation 10c) | DTD and entity declarations are refused before parsing; expat does not resolve external entities |
| Minified console JavaScript (6) | False positive | Patterns inside compiled framework code (template-string and NaN idioms) |
| `return` inside `__init__`, unclosed file object (4) | False positive | Nested functions inside `__init__`; a long-lived log file closed on exit |

**Result:**
- no unresolved confirmed Critical or High finding;
- one confirmed defect, fixed and retested;
- one advisory tracked as not applicable.

## Retest (commit `4ab7306`, consolidated M8 validation, 2026-12-04 UTC)

| | First run | Retest |
|---|---|---|
| Findings | 2,188 | 2,343 (the M8 code and tests add scanner observations) |
| Suspected critical / high / medium / low | 1 / 201 / 169 / 1,816 | 1 / 206 / 171 / 1,964 |
| Local-path rule ids (report / SARIF / database) | 680 / 375 / 520 | **0 / 0 / 0** |
| Evidence integrity | verified | verified |

- The 5 additional High findings belong to the false-positive classes above: argument-list subprocess calls,
  a deliberate poll sleep, and the Python 3.7 compatibility rule.
- The critical is the same tracked build-time advisory.
- **Result:** no unresolved confirmed High or Critical finding. The rule-id defect is also retested by unit
  and real-scanner tests on every validation.

### Retest on the continuation commit (`6023619`, 2026-12-04)

| Finding counts | Value |
|---|---|
| Total findings | 2,473 |
| Suspected critical / high / medium / low | 1 / 220 / 190 / 2,061 |
| Local-path rule ids | 0 |

- The 13 additional High findings come from the new VM runtime, tools and tests. All are in the false-positive
  classes above: argument-list subprocess calls, including `CompletedProcess` objects in test fakes, and
  deliberate poll or hold sleeps.
- No unresolved confirmed High or Critical finding.

## Retest on the 1.2.0 improvement-cycle candidate (`b122637`, 2026-12-14 UTC)

| Finding counts | Value |
|---|---|
| Total findings | 3,201 (1.2.0 v1 candidate `5743ea2`: 3,449) |
| Source-confirmed low / medium | 2 / 1 (unchanged control observations: shell strict mode in two helper scripts, a launchd KeepAlive without throttle in the VM provisioning agent) |
| Suspected high / medium / low | 104 / 203 / 2,891 (v1 candidate: 247 / 295 / 2,904; the reduction comes from security-category-only reporting) |
| Release decision | INSUFFICIENT EVIDENCE (static-only, expected) |
| Evidence integrity | verified |

- Every High finding was triaged by reading the code: **0 confirmed High or Critical findings**.
- All but one class belong to the false-positive or accepted-design classes above, or to intentionally vulnerable
  Swift test fixtures and a loopback-only DevTools WebSocket to a SAFE-owned container.
- New class from the cycle's own rule `safe.python.path-traversal-file-response`: one finding on the console's
  `/static/{name}` route, a false positive (exact allowlist). Recorded in known limitations; not changed after the
  implementation freeze.

## Dependency alerts on the public repository (GitHub Dependabot: 11 open on 2026-12-04, 12 after a second `cross-spawn` advisory)

| Package (scope) | Alerts | Disposition |
|---|---|---|
| `cross-spawn` (console build, development) | 1 critical, 1 high | Windows-only, build-time, not shipped (R-59, R-61) |
| `minimatch` (console build, development) | 2 medium | Build-time glob handling of the console's own sources; not shipped |
| `mcp` (pinned Semgrep tool environment) | 1 high, 4 medium | Not reachable. SAFE runs `semgrep scan` only, never Semgrep's MCP client or server, and the Seatbelt profile denies all network. Every Semgrep release through 1.188.0 pins `mcp==1.29.0`, so no supported fix exists. R-61 |
| `opentelemetry-api` (pinned Semgrep tool environment) | 2 medium | Not reachable. Trace-context headers come only from network requests, and Semgrep runs offline in the sandbox. SAFE's own runtime already uses the fixed 1.45.2 |
| `wcmatch` (pinned Semgrep tool environment) | 1 medium | **Reachable, availability only.** A target controls its file names, so a crafted name can slow Semgrep's glob matching. Bounded by the sandbox, the work-unit timeout and supervision. A timed-out scanner is reported failed or partial, never clean. Semgrep pins `wcmatch~=8.3`, so no supported fix exists. Tracked separately as R-62 |

The alerts are not dismissed on GitHub. That is an owner action, and these dispositions are its basis.

## Limitations

- Static analysis and code review only. SAFE's runtime surfaces (console, relay) are covered by the existing
  E2E and abuse-case suites, not by a dynamic scan of SAFE itself.
- Real-model review of SAFE was not performed (no authorized inference).
