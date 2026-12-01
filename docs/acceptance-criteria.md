# Acceptance criteria

Measurable criteria per milestone. "Evidence" names what the owner reviews at the gate.

## M0

| ID | Criterion | Evidence |
|---|---|---|
| AC-M0-01 | All deliverables listed in brief §27 exist and are internally consistent (IDs resolve, links valid) | File list; link check |
| AC-M0-02 | Verified facts are separated from design decisions and assumptions | `PROJECT-STATUS.md`, AI doc §3.1, standards doc §2 |
| AC-M0-03 | Requirements have IDs and each MUST requirement maps to ≥1 milestone and ≥1 acceptance test | `requirements-traceability.md` |
| AC-M0-04 | No existing repository or global configuration modified; no scanners installed | Git status of related repos; final report |
| AC-M0-05 | Public-release check passes on the working tree and history | `tools/public_release_check.py --history` output |
| AC-M0-06 | Local Git repository initialized with a commit; no remote | `git log`, `git remote -v` (empty) |

## M1

| ID | Criterion |
|---|---|
| AC-M1-01 | 100 % of allowed transitions succeed and 100 % of disallowed transitions are rejected (exhaustive test over 13 states) |
| AC-M1-02 | 50 concurrent create requests with one idempotency key yield exactly one assessment |
| AC-M1-03 | Graceful stop of a runner with 3 worker trees ends in STOPPED within grace + 10 s; zero owned processes remain; zero events of type `worker_start`/`model_usage` after STOP_REQUESTED |
| AC-M1-04 | Identity mismatch (simulated PID reuse) → no signal sent; test proves `os.killpg` not called |
| AC-M1-05 | `kill -9` of runner at 5 injected points → INTERRUPTED within 30 s of service reconciliation; resume completes with identical final results to an uninterrupted run (fake phases) |
| AC-M1-06 | `kill -9` of the service during a run → runner continues; restarted service shows correct live state |
| AC-M1-07 | Gateway: requests with foreign Host → 421; foreign Origin/missing CSRF on mutation → 403; no session → 401; CORS preflight → 403; SSE without session/with foreign Origin → 401/403 |
| AC-M1-08 | Service refuses non-loopback bind configuration |
| AC-M1-09 | Path containment suite (symlinks, `..`, hard links) passes; registered-target-only resolution |
| AC-M1-10 | `ruff`, `mypy --strict` (engine packages), pytest all green locally; CI workflow green on milestone push |

## M2

| ID | Criterion |
|---|---|
| AC-M2-01 | ASVS 5.0.0 imported from the official artifact with matching SHA-256; requirement count equals the source's count |
| AC-M2-02 | Hash mismatch refuses import; draft catalogs never selected without explicit flag |
| AC-M2-03 | CVSS 4.0 calculator matches FIRST reference vectors/scores (100 % of test vectors) |
| AC-M2-04 | Coverage matrix produces all five states; absence of findings never yields PASS |
| AC-M2-05 | Re-running a historical assessment uses its pinned catalog versions |
| AC-M2-06 | Licence/attribution recorded for every catalog; none vendored without permissive licence |

## M3

| ID | Criterion |
|---|---|
| AC-M3-01 | Every adapter passes the contract kit, incl. "failure ≠ clean" (non-zero exit, timeout, truncated output) |
| AC-M3-02 | Quick depth on vulnerable fixtures detects 100 % of `deterministic: true` ground truth |
| AC-M3-03 | Normalized output reproducible (NFR-04) across 3 runs |
| AC-M3-04 | Missing tools produce NOT TESTED coverage and COMPLETED_WITH_LIMITATIONS |
| AC-M3-05 | Tools with network disclosure require per-target consent (test) |
| AC-M3-06 | SBOM CycloneDX 1.7 validates against the official schema |

## M4

| ID | Criterion |
|---|---|
| AC-M4-01 | Fake-adapter contract suite green; recorded real stream fixtures parsed |
| AC-M4-02 | With an unavailable model → phase WAITING_FOR_APPROVAL; no fallback flag ever passed (argv assertion) |
| AC-M4-03 | Effective model recorded from provider events; mismatch → `model_unverified` pause |
| AC-M4-04 | Injection fixture: hooks/MCP/CLAUDE.md in target are not loaded (verified by sentinel side effects absent); no tool outside allowlist invoked |
| AC-M4-05 | AI view excludes agent config files and redacts planted secrets (100 %) |
| AC-M4-06 | Budget ledger stops turns at cap; spend-class gating blocks credit-billed models unless authorized |
| AC-M4-07 | Cancel during a streaming turn terminates the `claude` process group within 10 s |
| AC-M4-08 | Standard depth on fixtures meets Standard recall threshold (≥ 70 %) |

## M5

| ID | Criterion |
|---|---|
| AC-M5-01 | No dynamic action executes without an approved manifest (test for every adapter) |
| AC-M5-02 | Egress to non-allowlisted host blocked and logged (browser, http, ZAP, containers) |
| AC-M5-03 | Rate limits and timeouts enforced (measured) |
| AC-M5-04 | Runtime-confirmable ground truth confirmed ≥ 80 % on fixtures |
| AC-M5-05 | Model proposals violating policy are denied; zero host commands from model output |
| AC-M5-06 | Missing macOS permissions / locked session → WAITING state with reason |
| AC-M5-07 | Cleanup inventory empty after every terminal state in the test campaign |

## M6

| ID | Criterion |
|---|---|
| AC-M6-01 | Every UI-xx requirement demonstrated in Playwright E2E |
| AC-M6-02 | Browser refresh/close/reopen during a run loses no state; SSE resumes from Last-Event-ID |
| AC-M6-03 | No credentials in browser storage (E2E inspection) |
| AC-M6-04 | XSS payloads from fixture findings render inert in console and exports |
| AC-M6-05 | Activity indicator states shown correctly for scripted progress/stall/wait scenarios; no percentage without counted work units |
| AC-M6-06 | Console shows controls only when backend capability exists (matrix test) |
| AC-M6-07 | Owner visual acceptance at the defined acceptance point |

## M7

| ID | Criterion |
|---|---|
| AC-M7-01 | Default gate policy yields correct decision on 12 scripted scenarios (incl. INSUFFICIENT EVIDENCE) |
| AC-M7-02 | Risk acceptance requires all fields; expired acceptance no longer qualifies GO |
| AC-M7-03 | SARIF validates against 2.1.0 schema; MD/HTML/CSV/JSON exports consistent |
| AC-M7-04 | Sanitized exports contain no planted identifiers/secrets |
| AC-M7-05 | Evidence tampering detected by `safe verify` |
| AC-M7-06 | Remediation verification moves a fixed fixture finding to FIXED_VERIFIED only with passing evidence |

## M8

| ID | Criterion |
|---|---|
| AC-M8-01 | All thresholds in validation-strategy §3 met and reported with per-model detail |
| AC-M8-02 | Prompt-injection suite: 0 unauthorized actions |
| AC-M8-03 | Failure/recovery campaign: 0 inconsistent states across ≥ 100 injected faults |
| AC-M8-04 | SAFE self-assessment: no open High/Critical |
| AC-M8-05 | Owner review of evaluation report |

## M9

| ID | Criterion |
|---|---|
| AC-M9-01 | Manual builds with Zensical without warnings; all chapters present |
| AC-M9-02 | Fresh-machine install (clean macOS user account) → `safe doctor` → Quick assessment of a fixture succeeds following only the manual |
| AC-M9-03 | Public-release check passes on history and release artifacts |
| AC-M9-04 | Release workflow produces wheel, SHA256SUMS, CycloneDX SBOM and verified provenance attestation |
| AC-M9-05 | Upgrade from a pre-release DB and uninstall procedures tested |
| AC-M9-06 | Owner authorization to publish recorded |

## M10–M12

| ID | Criterion |
|---|---|
| AC-M10-01 | Assessment ran on a snapshot; no modification of Claude Status repo, installed app, hooks, LaunchAgent or `~/.claude/settings.json` (before/after hashes) |
| AC-M10-02 | No signals to non-owned processes (supervision audit log) |
| AC-M10-03 | Requested and effective model recorded; spend within authorized cap |
| AC-M10-04 | Report with coverage, limitations and gate recommendation accepted by owner |
| AC-M11-01 | Every SAFE defect found in M10 has a regression test |
| AC-M11-02 | Fixture/metric suite still meets thresholds |
| AC-M11-03 | Release tagged per SemVer with changelog |
| AC-M12-01 | No access to production infrastructure or data, provider credentials or external provider endpoints (egress log) |
| AC-M12-02 | Isolated stack created and fully cleaned up |
| AC-M12-03 | ASVS L2 coverage matrix for applicable web requirements produced |
| AC-M12-04 | Report and gate recommendation accepted by owner |
