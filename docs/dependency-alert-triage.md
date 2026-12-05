# Dependabot alert triage (M8 release readiness, 2026-12-05)

Twelve alerts are open on `main`. All were raised on 2026-12-03/04, before the M8 Stage C work. None of them is
dismissed on GitHub: dismissal is the owner's decision at the M8 gate. Release dates below are from PyPI and the npm
registry. The project's two-week release-age buffer (`exclude-newer`) applies to every upgrade.

## Summary

| Alert(s) | Package | Where | Advisory | Reachable in SAFE? | Fix available inside the buffer? | Decision |
|---|---|---|---|---|---|---|
| #2 (critical), #12 (high) | `cross-spawn` 7.0.6 | `console/package-lock.json`, dev only (ESLint, execa) | Command or argument injection **on Windows** when spawning batch files or quoting arguments | No. Build-time tooling only. SAFE builds and runs on macOS, and the static console export ships no Node code | 7.1.0 was released 2026-11-28, so it becomes eligible on **2026-12-12** | Upgrade through a lockfile override once eligible. Until then, accepted as not applicable (Windows-only, development-only) |
| #1, #3 (medium) | `minimatch` 10.2.6 (ts-morph) and 3.1.5 (ESLint) | `console/package-lock.json`, dev only | Glob-expansion DoS; `escape()` mismatch | No. These run only on SAFE's own source globs during lint and build. The shipped console contains neither | Fixes exist only in 11.0.8+, which the dependents' ranges (`^3.1.5`, `^10.0.1`) exclude | Wait for the dependents to update; not applicable at runtime |
| #4, #6, #7, #8 (medium), #10 (high) | `mcp` 1.29.0 | Semgrep scanner pin set (`scanners/requirements/semgrep.txt`) | MCP client/server HTTP transports: OAuth redirection, token audience, cross-origin redirects, `$ref` fetches, session accumulation | No. SAFE runs only `semgrep scan` (no `semgrep mcp`), under a sandbox that denies all network access | No. Every Semgrep release through 1.188.0 (2026-12-02) pins `mcp==1.29.0` | Wait for an upstream Semgrep release; recheck at each scanner update |
| #5, #9 (medium) | `opentelemetry-api` 1.37.0 | Semgrep pin set | Quadratic or unbounded parsing of `traceparent` and `tracestate` | No. Metrics and tracing are off (`--metrics=off`, `SEMGREP_SEND_METRICS=off`), there is no network, and no trace headers are parsed from input | Semgrep 1.188.0 allows `~=1.45.2` (fixed). It was released 2026-12-02, so it becomes eligible on **2026-12-16** | Upgrade the scanner pin to Semgrep ≥ 1.188.0 once eligible, after a scanner regression run |
| #11 (medium) | `wcmatch` 8.5.2 | Semgrep pin set | Polynomial-time ReDoS when untrusted names are matched against multi-star patterns | **Partly.** Target file paths are untrusted names, and Semgrep matches them against its own include and exclude patterns. Target `.semgrepignore` files are ignored (`--x-ignore-semgrepignore-files`). The impact is availability only, bounded by the per-file timeout (30 s) and the scanner job's wall-clock limit inside the sandbox | No. Semgrep pins `wcmatch~=8.3`; the fix is 11.2 | Accepted residual risk (bounded slowdown of one scan); recheck at each scanner update |

## Notes

- No alert affects SAFE's own Python dependencies (`uv.lock`) or the shipped console bundle.
- **Upgrades that become eligible after the buffer:** `cross-spawn` on 2026-12-12 and Semgrep 1.188.0 on 2026-12-16.
  Neither is a v1.0 blocker by the analysis above. They are listed for the owner's decision at the M8 gate.
- After an upgrade, close the alerts by merging the fix. Do not dismiss them.
