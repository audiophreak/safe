# Dependabot alert triage (M8 release readiness, 2026-12-05)

Twelve alerts were open on `main` at triage; two more (#13, #14: the same development-only console packages) were
raised on 2026-12-06 and are triaged below. The first twelve were raised on 2026-12-03/04, before the M8 Stage C work.
None of them is dismissed on GitHub: dismissal is the owner's decision at the M8 gate. Release dates below are from PyPI and the npm
registry. The project's two-week release-age buffer (`exclude-newer`) applies to every upgrade.

## Summary

| Alert(s) | Package | Where | Advisory | Reachable in SAFE? | Fix available inside the buffer? | Decision |
|---|---|---|---|---|---|---|
| #2 (critical), #12 (high) | `cross-spawn` 7.0.6 | `console/package-lock.json`, dev only (ESLint, execa) | Command or argument injection **on Windows** when spawning batch files or quoting arguments | No. Build-time tooling only. SAFE builds and runs on macOS, and the static console export ships no Node code | 7.1.0 was released 2026-11-28, so it becomes eligible on **2026-12-12** | Upgrade through a lockfile override once eligible. Until then, accepted as not applicable (Windows-only, development-only) |
| #1, #3 (medium) | `minimatch` 10.2.6 (ts-morph) and 3.1.5 (ESLint) | `console/package-lock.json`, dev only | Glob-expansion DoS; `escape()` mismatch | No. These run only on SAFE's own source globs during lint and build. The shipped console contains neither | Fixes exist only in 11.0.8+, which the dependents' ranges (`^3.1.5`, `^10.0.1`) exclude | Wait for the dependents to update; not applicable at runtime |
| #13 (high), added 2026-12-06 (M9) | `cross-spawn` 7.0.6 | `console/package-lock.json`, dev only (ESLint, execa) | Command injection **on Windows** when the command is not a plain program name or path (GHSA-w3gc-668g-rf8f) | No, for the same reasons as #2/#12: build-time tooling only, no Windows runner, no Node code shipped | 7.1.1 was released 2026-11-28, so it becomes eligible on **2026-12-12**, together with 7.1.0 | Same as #2/#12: upgrade to 7.1.1 through the lockfile override once eligible (issue #1). Not dismissed |
| #14 (low), added 2026-12-06 (M9) | `minimatch` 11.0.9 (`@typescript-eslint/typescript-estree`) | `console/package-lock.json`, dev only | A prototype key bypasses cache-key weighting in the shared matcher cache (GHSA-3924-r96c-gp9w) | No. It matches only the repository's own globs during lint. The shipped console does not contain it | 11.0.10 was released 2026-11-30 and fits the dependent's range (`^11.0.1`); it becomes eligible on **2026-12-14** | Lockfile update once eligible (issue #3). Not dismissed |
| #4, #6, #7, #8 (medium), #10 (high) | `mcp` 1.29.0 | Semgrep scanner pin set (`scanners/requirements/semgrep.txt`) | MCP client/server HTTP transports: OAuth redirection, token audience, cross-origin redirects, `$ref` fetches, session accumulation | No. SAFE runs only `semgrep scan` (no `semgrep mcp`), under a sandbox that denies all network access | No. Every Semgrep release through 1.188.0 (2026-12-02) pins `mcp==1.29.0` | Wait for an upstream Semgrep release; recheck at each scanner update |
| #5, #9 (medium) | `opentelemetry-api` 1.37.0 | Semgrep pin set | Quadratic or unbounded parsing of `traceparent` and `tracestate` | No. Metrics and tracing are off (`--metrics=off`, `SEMGREP_SEND_METRICS=off`), there is no network, and no trace headers are parsed from input | Semgrep 1.188.0 allows `~=1.45.2` (fixed). It was released 2026-12-02, so it becomes eligible on **2026-12-16** | Upgrade the scanner pin to Semgrep ≥ 1.188.0 once eligible, after a scanner regression run |
| #11 (medium) | `wcmatch` 8.5.2 | Semgrep pin set | Polynomial-time ReDoS when untrusted names are matched against multi-star patterns | **Partly.** Target file paths are untrusted names, and Semgrep matches them against its own include and exclude patterns. Target `.semgrepignore` files are ignored (`--x-ignore-semgrepignore-files`). The impact is availability only, bounded by the per-file timeout (30 s) and the scanner job's wall-clock limit inside the sandbox | No. Semgrep pins `wcmatch~=8.3`; the fix is 11.2 | Accepted residual risk (bounded slowdown of one scan); recheck at each scanner update |

## Owner disposition (2026-12-05) and tracking

The owner accepted this reachability analysis **provisionally, subject to the evidence below**. No alert is dismissed,
and the two-week release-age buffer stays. Backlog issues: cross-spawn upgrade
([#1](https://github.com/audiophreak/safe/issues/1)), Semgrep ≥ 1.188.0 upgrade
([#2](https://github.com/audiophreak/safe/issues/2)), upstream fixes for minimatch and mcp
([#3](https://github.com/audiophreak/safe/issues/3)), wcmatch residual risk and review trigger
([#4](https://github.com/audiophreak/safe/issues/4)).

### Coverage: shipped product and build/release pipeline (verified 2026-12-05)

| Package | Shipped product | Build and release pipeline |
|---|---|---|
| `cross-spawn` | Not shipped: the console is a static export with no Node code | Runs during console lint and build only on macOS (local) and on ubuntu-latest/macos-latest (hosted CI). There is no Windows runner, so the Windows-only flaw cannot trigger |
| `minimatch` | Not shipped | ESLint and the shadcn CLI (ts-morph) match only the repository's own globs. Hosted CI starts only manually or on milestone tags, with no pull-request trigger, so no outside contribution runs in it |
| `mcp`, `opentelemetry-api` | Installed only into the SAFE-managed scanner environment (`safe tools install semgrep`). SAFE runs only `semgrep scan`, with metrics off, inside a sandbox without network | Not present: hosted CI installs only gitleaks and syft |
| `wcmatch` | As above. Partly reachable, availability only (see below) | Not present |

### wcmatch: enforced bound and review trigger

The bound is enforced in code (`safe_framework/scanners/adapters.py`, `scanners/execution.py`):
- Semgrep runs with `--timeout 30` (per file and rule), `--max-target-bytes 2000000` and
  `--x-ignore-semgrepignore-files`, so targets cannot supply patterns.
- The scanner job is limited to 1,200 s wall clock and 900 s CPU, then terminated and recorded as TIMEOUT (coverage
  incomplete, never PASS).

The worst case is a slower scan of one target. **Review triggers:** every Semgrep pin update; an upstream release
that relaxes `wcmatch~=8.3`; any scan TIMEOUT caused by path matching; at the latest 2027-01-05 (issue #4).

## Notes

- No alert affects SAFE's own Python dependencies (`uv.lock`) or the shipped console bundle.
- **Upgrades that become eligible after the buffer:** `cross-spawn` (7.1.1) on 2026-12-12, `minimatch` 11.0.10 on
  2026-12-14 and Semgrep 1.188.0 on 2026-12-16.
  Neither is a v1.0 blocker by the analysis above. They are listed for the owner's decision at the M8 gate.
- After an upgrade, close the alerts by merging the fix. Do not dismiss them.

## Reconciliation for the standalone readiness program (2026-12-13)

Rechecked against the registries on 2026-12-13 (issue #5, owner revision 2026-12-13). No alert is dismissed and the
two-week release-age buffer is unchanged. Hosted CI still has no pull-request trigger (workflow_dispatch and tags
only), so the build-pipeline reachability statements above still hold.

| Alerts | Package | Action / disposition | Residual risk | Upstream | Review trigger |
|---|---|---|---|---|---|
| #2, #12, #13 | `cross-spawn` | **Upgraded 7.0.6 → 7.1.2** (published 2026-11-29, past the buffer) through the lockfile; console lint, typecheck and unit tests pass and the shipped static export is byte-identical. Closes issue #1 when merged | none (Windows-only flaw; Next.js also vendors its own copy, used only by build tooling on macOS) | — | — |
| #14 | `minimatch` 11.0.9 (typescript-estree) | 11.0.10 fits `^11.0.1` but is eligible only on **2026-12-14**; development-only, matches only the repository's own globs | none at runtime; build-time only | 11.0.10 released | 2026-12-14: lockfile update |
| #1, #3 | `minimatch` 3.1.5 (ESLint), 10.2.6 (ts-morph) | unchanged: no fix in the 3.x/10.x lines; dependents exclude 11.x; development-only | none at runtime | ESLint plugins and ts-morph moving to minimatch ≥ 11 | each console dependency update; 2027-01-05 at the latest |
| #5, #9 | `opentelemetry-api` 1.37.0 (Semgrep pin set) | Semgrep 1.188.0 (published 2026-12-02) allows the fix; eligible **2026-12-16**; Semgrep 1.189.0 (2026-12-09) later. Not reachable (metrics off, no network, no trace headers parsed) | none identified | Semgrep ≥ 1.188.0 | 2026-12-16: pin update with the scanner regression suite (issue #2) |
| #4, #6, #7, #8, #10 | `mcp` 1.29.0 (Semgrep pin set) | unchanged: every Semgrep release through 1.189.0 still pins `mcp==1.29.0`; SAFE never runs `semgrep mcp`; sandbox without network | none identified (code path not executed) | a Semgrep release that relaxes the pin | each Semgrep pin update; 2027-01-05 at the latest |
| #11 | `wcmatch` 8.5.2 (Semgrep pin set) | unchanged: Semgrep 1.189.0 still requires `wcmatch~=8.3`; bounded by the per-file timeout, the job's wall-clock and CPU limits and the sandbox | availability only: one scan of one target can be slowed to the limits (TIMEOUT is never PASS) | a Semgrep release allowing wcmatch ≥ 11.2 | each Semgrep pin update; any path-matching TIMEOUT; 2027-01-05 at the latest |
