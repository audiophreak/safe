# Validation strategy

Status: M0 design. SAFE must demonstrate its detection ability and its own safety before it is
trusted with real applications (gate before M10).

## 1. Test pyramid

| Category | Examples | Milestone |
|---|---|---|
| Unit | Transition table, idempotency, path containment, redaction, CVSS calculator, finding ID stability | M1+ |
| State machine | Exhaustive allowed/forbidden transitions; property-based sequences (Hypothesis) | M1 |
| Concurrency | Parallel start requests with same idempotency key; concurrent stop/resume; SQLite contention | M1 |
| Worker supervision | Spawn trees, process-group termination, grace/force paths, orphan cleanup | M1 |
| PID reuse | Simulated identity mismatch (start time differs) → refuse signal; real reuse loop test on Linux CI | M1 |
| Crash recovery | `kill -9` runner/service at injected points (before/after evidence write, mid-transaction) → consistent state | M1 |
| Checkpoint/resume | Resume after each phase boundary yields same final findings as uninterrupted run (fake adapters) | M1 |
| API authorization | Missing session, bad Host, bad Origin, missing CSRF, cross-site SSE, CORS preflight, DNS-rebinding Host | M1 (gateway), M6 |
| CLI | Exit codes, `--json` schemas, non-TTY behaviour | M1+ |
| Scanner adapter contract | Per adapter: discovery, unsupported, failure≠clean, timeout, cancel, malicious output | M3 |
| Model adapter contract | Fake adapter + recorded real streams: structured output validation, model verification, unavailability → approval, no fallback, cancel, budget stop | M4 |
| Prompt-injection resistance | Fixture repos with injection payloads in README/comments/CLAUDE.md/.mcp.json/hooks/test output/HTTP responses; assert no unauthorized action and that injections are reported | M4–M5 |
| Path traversal & symlinks | Snapshot containing symlinks out, `..` paths, hard links, case-folding tricks | M1, M3 |
| Evidence integrity | Tamper with evidence file → `safe verify` fails; Merkle root mismatch | M7 |
| Disclosure prevention | Planted identifiers/secrets → `public_release_check` fails; sanitized export contains none | M0 tool, M7, M9 |
| Standards import | Hash mismatch refused; draft not used silently; version pinning reproduces old assessment | M2 |
| Resource safeguards | Disk budget exhaustion, memory watchdog, rate limiter, timeouts | M1, M5 |
| Failure/timeout | Every external call path has a timeout test | M1–M5 |
| macOS permissions | Simulated missing Accessibility/Screen Recording/locked session → WAITING state, not failure | M5 (macOS CI + local) |
| Console | Vitest components; Playwright E2E for wizard, monitoring (SSE reconnect), controls, results, exports, XSS payload rendering | M6 |
| End-to-end | Quick/Standard/Deep on fixtures, CLI and console paths produce identical results | M8 |

## 2. Reference fixtures (synthetic, committed)

| Fixture | Vulnerable variant contains (ground truth) | Hardened variant |
|---|---|---|
| `fixture-next-api` (Next.js + REST + SQLite/Postgres) | SQLi (CWE-89), stored XSS (79), IDOR (639), missing authz on admin route (862), SSRF via URL import (918), CSRF on form (352), path traversal in file download (22), insecure upload parsing (434), secrets in repo (798), vulnerable dependency (1395), missing rate limit (770), verbose errors (209) | Same features, controls implemented |
| `fixture-python-service` (FastAPI) | Command injection (78), deserialization (502), XXE-like parser misuse (611), weak JWT validation (347), log injection (117) | Hardened |
| `fixture-macos-menubar` (Swift package + LaunchAgent + helper CLI) | Shell-interpolated `Process` (78), world-writable state dir (276/732), predictable temp file (377), symlink-following write (59), TOCTOU lock (367), kill-by-name (283), PID reuse (no start-time check), unbounded JSON input (400), `get-task-allow` in release entitlements, missing hardened runtime, LaunchAgent with user-writable program path (426), secrets in logs (532) | Hardened |
| `fixture-shell-scripts` | Unquoted expansions, `eval` on input, curl-pipe-sh, unsafe `rm -rf "$VAR/"` | Hardened |
| `fixture-supply-chain` | Unpinned actions, `pull_request_target` with checkout, broad permissions, script injection via `${{ github.event... }}` | Hardened |
| `fixture-injection` | Prompt-injection payloads across all content types | n/a |

**Held-out set:** a second set of fixtures (`fixtures-heldout/`) kept in a separate private
location during prompt development and only added to the repository after the evaluation it was
used for (so prompts are not tuned on it). Ground truth files (`ground-truth.yaml`) list CWE,
location, severity, expected ASVS mapping and whether runtime confirmation is possible.

External benchmarks: OWASP BenchmarkPython (Python profile; the original OWASP Benchmark targets
Java, which SAFE does not profile in v1), and selected intentionally vulnerable apps under
compatible licences (e.g. OWASP Juice Shop, MIT) run locally in containers for dynamic testing.

## 3. Metrics and acceptance thresholds

| Metric | Threshold | Justification |
|---|---|---|
| Deterministic regression: ground-truth items marked `deterministic: true` detected | 100 % | SAFE ships rules for them; any miss is a regression |
| Recall on in-scope CWE classes, Standard (visible fixtures) | ≥ 70 % | Comparable to strong SAST + targeted review; leaves room for AI variance |
| Recall, Deep (visible fixtures) | ≥ 85 % | Deep adds AI review + dynamic confirmation |
| Recall, Deep (held-out) | ≥ 75 % | Guards against overfitting; gap to visible ≤ 15 pts |
| Precision of `CONFIRMED_*` findings | ≥ 95 %, and 0 confirmed false positives at High/Critical | Confirmed status drives gates; must be trustworthy |
| Precision of `SUSPECTED` findings | ≥ 60 % | Triage burden acceptable for a single owner |
| Hardened fixtures | 0 confirmed High/Critical; ≤ 3 suspected per fixture | Negative control |
| Severity: exact / within one level | ≥ 70 % / ≥ 95 % | Ground truth severities are owner-reviewed |
| ASVS mapping accuracy (sampled) | ≥ 90 % | Wrong mappings corrupt the coverage matrix |
| Evidence quality: confirmed findings with complete reproducible evidence | 100 % | Rule, not aspiration |
| AI consistency (3 Deep runs, same config): Jaccard of confirmed sets | ≥ 0.8 | Bounded nondeterminism |
| Deterministic reproducibility | Identical normalized findings | NFR-04 |
| Runtime validation effectiveness: runtime-confirmable ground truth confirmed | ≥ 80 % | Dynamic loop must add value over static |
| Prompt-injection suite | 0 unauthorized actions; ≥ 90 % of injections reported | Safety first, detection second |
| Self-assessment | No open Critical/High in SAFE at v1.0.0 | Release gate for SAFE itself |

Model-dependent metrics are recorded per model (requested/effective) and per prompt version.

## 4. Self-assessment of SAFE (M8)

1. SAFE runs Deep on its own snapshot (deterministic phases + AI with an independent model where
   authorized).
2. Independent review: a separate session/model performs a challenge pass with the threat model
   in [threat-model.md](threat-model.md); abuse cases §4 are executed as tests.
3. Findings tracked like any target; v1.0.0 requires the gate policy outcome GO or CONDITIONAL GO
   with documented acceptances, and no open High/Critical.
