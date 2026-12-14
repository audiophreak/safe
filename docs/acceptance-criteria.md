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
| AC-M1-11 | Billing rules fail closed (BILL-01…08): unauthorized, unlimited or unknown-billing paid usage refused; substitution detected; no real provider callable in M1 (INT-04) |
| AC-M1-12 | Resource safeguards: start refused below the free-space preflight; quota exceeded fails the assessment; low free space pauses work (WAITING_FOR_DEPENDENCY); worker output bounded; temporary files cleaned up |
| AC-M1-13 | Public-release check passes on tree, history and commit metadata; planted runtime artifacts/tokens/home paths are detected |
| AC-M1-14 | Simulated phases are explicit: `safe assess` refuses without `--simulate`; every simulated phase/outcome is labelled; security verdict `NOT_ASSESSED` |

### M1 evidence (local, 2026-12-01)

| ID | Result | Evidence (tests) |
|---|---|---|
| AC-M1-01 | Met | `tests/test_states.py::test_exhaustive_transitions` (169 pairs: 27 allowed, 142 rejected, state unchanged, no history for rejected) |
| AC-M1-02 | Met | `tests/test_engine.py::test_fifty_concurrent_creates_yield_one_assessment`; concurrent starts → one runner |
| AC-M1-03 | Met | `test_graceful_stop_with_three_worker_trees` (3 workers × 2 children; STOPPED within grace + 10 s; no owned process; no `worker_start`/`model_usage` after STOP_REQUESTED); escalation and force-stop tests |
| AC-M1-04 | Met | `tests/test_identity.py::test_pid_reuse_never_signalled` (`os.killpg`/`os.kill` mocked and asserted not called) |
| AC-M1-05 | Met | `test_runner_sigkill_then_resume_is_deterministic[5 points]` (INTERRUPTED ≤ 30 s, orphans terminated, identical `results_sha256`, completed units not re-run) |
| AC-M1-06 | Met | `tests/test_service.py::test_service_end_to_end` (service `kill -9` mid-run, runner continues, restarted service shows live state, session survives) |
| AC-M1-07 | Met | `tests/test_api.py` (foreign Host 421; foreign Origin / missing CSRF 403; no session 401; preflight 403; SSE 401/403) and real-server checks |
| AC-M1-08 | Met | `tests/test_config.py::test_non_loopback_bind_refused`, `tests/test_service.py::test_non_loopback_configuration_refused` |
| AC-M1-09 | Met | `tests/test_fsutil.py`, `tests/test_targets_snapshot.py` (symlinks, `..`, hard links, swapped target, registered-target-only API registration) |
| AC-M1-10 | **Partially met** | ruff, `mypy --strict`, pytest green locally; CI workflow defined but **not run** (no push authorized) |
| AC-M1-11 | Met | `tests/test_policy_adapters.py::test_billing_fail_closed`, `test_no_silent_model_substitution`, config invariants |
| AC-M1-12 | Met | `test_disk_preflight_blocks_start`, `test_storage_quota_exceeded_fails_assessment`, `test_low_disk_pauses_with_waiting_for_dependency`, `test_bounded_reader_limits_output`, temp-dir cleanup assertion |
| AC-M1-13 | Met | `tools/public_release_check.py --history` PASS; `tests/test_release_check.py` |
| AC-M1-14 | Met | `test_real_assessment_refused_without_simulate`, `test_quick_assessment_completes_honestly`, CLI exit-code tests |

## M2

| ID | Criterion |
|---|---|
| AC-M2-01 | ASVS 5.0.0 imported from the official artifact with matching SHA-256; requirement count equals the source's count |
| AC-M2-02 | Hash mismatch refuses import; draft catalogs never selected without explicit flag |
| AC-M2-03 | CVSS 4.0 calculator matches FIRST reference vectors/scores (100 % of test vectors) |
| AC-M2-04 | Coverage matrix produces all five states; absence of findings never yields PASS |
| AC-M2-05 | Re-running a historical assessment uses its pinned catalog versions |
| AC-M2-06 | Licence/attribution recorded for every catalog; none vendored without permissive licence |
| AC-M2-07 | Schemas (Pydantic + generated JSON Schema) exist and validate positive/negative fixtures for: target identities of all eight kinds, assessment targets with roles, runtime environments, environment differences, testing configuration (capabilities, policy, ceilings), authorization manifest v2 (environments, production authorization, P5 rules), approval request/decision, validation state, correlation |
| AC-M2-08 | Schema invariants rejected in tests: production ceiling > P2, P4/P5 or destructive classes on production, P5 outside disposable environments, macOS exploit validation below I3, approval without binding hash/expiry, mutable reference used as identity |
| AC-M2-09 | Schemas for the 2026-12-02 additions validate positive/negative fixtures: approval revocation, nonce and execution counter, expiry checked against an execution time; destination policy (scheme/host/port/method, allowed addresses, forbidden address classes, redirect handling); disposable environment lifecycle and cleanup inventory; operation risk classes with minimum isolation (R0 never requires a VM; R3 on macOS requires I3); replica–production comparison with value sources (added 2026-12-02) |
| AC-M2-10 | Reconciliation additions (owner list of 2026-12-02): official ASVS counts cross-checked across CSV/JSON/flat JSON; cumulative L1/L2/L3 and justified L3 additions; versioned ids in every export; CWE classification rules (weakness only, deprecated refused with MITRE-cited references, usage guidance); applicability uncertainty kept in the denominator; explicit denominators; deterministic JSON/CSV exports with formula-injection protection; cross-assessment containment; applicability profile binding stored whole; crash-safe catalog install with quarantine and `verify`; transactional migrations; read-only API views (added 2026-12-02) |

## M3

| ID | Criterion |
|---|---|
| AC-M3-01 | Every adapter passes the contract kit, incl. "failure ≠ clean" (non-zero exit, timeout, truncated output) |
| AC-M3-02 | Quick depth on vulnerable fixtures detects 100 % of `deterministic: true` ground truth |
| AC-M3-03 | Normalized output reproducible (NFR-04) across 3 runs |
| AC-M3-04 | Missing tools produce NOT TESTED coverage and COMPLETED_WITH_LIMITATIONS |
| AC-M3-05 | Tools with network disclosure require per-target consent (test) |
| AC-M3-06 | SBOM CycloneDX 1.7 validates against the official schema |
| AC-M3-07 | `git_revision`, `artifact` and `container_image` targets: identities recorded (commit, SHA-256, image manifest digest, signature facts); a re-tagged image or moved tag is detected and refused as an identity change |
| AC-M3-08 | Capability selection: selected ∩ applicable plan shown before start; every excluded capability reported NOT TESTED with its reason (fixture matrix covering all 13 capabilities) |
| AC-M3-09 | Depth changes alter breadth only: identical policy, scope and capability exclusions at quick/standard/deep (test) |
| AC-M3-10 | Findings that carry a CWE classification are validated against the assessment's pinned CWE release: unknown ids, groupings/views, deprecated entries and MITRE "Prohibited" usage are refused; "Discouraged" is recorded with a warning (added 2026-12-02) |
| AC-M3-11 | SAFE-authored macOS and shell/launchd baseline controls with `static` or `configuration` verification are mapped to the M3 checks that verify them; controls without a check stay NOT TESTED with that reason; the baselines' content has been reviewed by the owner (added 2026-12-02) |

## M4

Status column added at the M4 gate (2026-12-02). Evidence: [m4-implementation.md](m4-implementation.md) §4.
"Local" means synthetic fixtures, the offline fake provider, the manual workflow, a local stub
executable or an SDK-shaped fake client. **No live provider was used.**

| ID | Criterion | Status (2026-12-02) |
|---|---|---|
| AC-M4-01 | Fake-adapter contract suite green; recorded real stream fixtures parsed | **Met for the API adapter; Claude Code adapter DEFERRED SCOPE.** Met: the fake/manual contract suite; 23 real Fable 5.2 / Opus 5.5 answers (plus 1 recorded refusal) parsed through the manual workflow; and **Stage C (2026-12-05): 23 real streamed structured responses through the API adapter** on included credits (ADR-0044). Each was validated against the canonical schema. Effective model = requested 23/23, efforts recorded, usage breakdown 23/23 with no anomalies (`results/adapter-evidence.json`). The first pilot was rejected before inference: HTTP 400 on unsupported schema keywords. It was fixed with audited provider wire schemas (ADR-0045) and is preserved in the record. **Claude Code adapter: DEFERRED SCOPE** (Stage B disabled; stub-tested only, never reported as passed) |
| AC-M4-02 | With an unavailable model → phase WAITING_FOR_APPROVAL; no fallback flag ever passed (argv assertion) | **Met (local).** The session waits; only the requested model was called; there are argv and API-kwargs assertions |
| AC-M4-03 | Effective model recorded from provider events; mismatch → `model_unverified` pause | **Met (local).** The response is discarded and a security event is recorded |
| AC-M4-04 | Injection fixture: hooks/MCP/CLAUDE.md in target are not loaded (verified by sentinel side effects absent); no tool outside allowlist invoked | **Met (local).** Sentinel absent from every request; no sentinel file created; Claude Code runs with `--safe-mode`, `--strict-mcp-config`, `--tools ""` and an empty cwd (stub-verified) |
| AC-M4-05 | AI view excludes agent config files and redacts planted secrets (100 %) | **Met (local).** All planted secrets absent from requests, bundles and manifests |
| AC-M4-06 | Budget ledger stops turns at cap; spend-class gating blocks credit-billed models unless authorized | **Met (local).** Per-assessment, monthly and request limits; subscription treated as metered; default USD 0 |
| AC-M4-07 | Cancel during a streaming turn terminates the `claude` process group within 10 s | **Met against a local stub process group** (not the real binary). Provider-side cancellation is not guaranteed |
| AC-M4-08 | Standard depth on fixtures meets Standard recall threshold (≥ 70 %) | **Met on Stage A evidence (operator-declared, metadata-corroborated), with recorded deviations.** Standard on the visible corpus: 7/8 combined (87.5 %), 6/8 AI-only, Fable 5.2. Deviations recorded by SAFE: the architecture request ran at effort medium instead of high, and the review was answered in a conversation shared with the earlier request. Owner acceptance of these deviations is part of AC-M8-05 (docs/m8-evaluation-report.md) |
| AC-M4-09 | Model proposals for runtime tests/validation are schema-validated and recorded but not executed in M4; proposals requesting broader permissions are denied and logged as security events (fake-model scripted suite) | **Met (local)** |
| AC-M4-10 | Model output asserting approval or confirmation never creates an approval record or changes verification status | **Met (local).** Schema refuses such fields; the database refuses "verified" status and AI CVSS |
| AC-M4-11 | (added) Per-target disclosure policy gates every provider; ZDR targets accept only the offline fake; Fable 5.2 never for ZDR | **Met (local)** |
| AC-M4-12 | (added) Approval bound to the disclosure-manifest hash; any change to snapshot, policy, routes or context blocks transmission | **Met (local)** |
| AC-M4-13 | (added) Manual workflow: export → import round trip with provenance; refuses model substitution, duplicates, foreign sessions, wrong nonces, symlinked files | **Met (local)** |
| AC-M4-14 | (added) Citations verified against transmitted chunks; duplicates merged; conflicts flagged; independent challenge decides source-supported vs challenge-rejected | **Met (local)** |
| AC-M4-15 | (added) Crash and cancellation recovery: completed units are not re-run; in-flight requests stay charged at their upper bound | **Met (local)** |

## M5

Status column added at the M5 gate. Evidence: [m5-implementation.md](m5-implementation.md) §5. "Local" means SAFE's synthetic reference applications in SAFE-owned Docker containers or a loopback synthetic server, with the deterministic synthetic provider (no real inference, no production system).

| ID | Criterion | Status (2026-12-02) |
|---|---|---|
| AC-M5-01 | No dynamic action executes without an approved manifest (test for every adapter) | **Met (local).** Every operation is denied without a current manifest/environment authorization (all operations tested); session start refused |
| AC-M5-02 | Egress to non-allowlisted host blocked and logged (browser, http, ZAP, containers) | **Met (local, M6).** http and containers as in M5. Browser: a page requesting a public IP and SAFE's internal canary had both requests aborted and recorded; the container has no route out (static + in-container probe). ZAP: an in-container self-check precedes every scan (no default route, direct IP fails), and the context is limited to the logical origin. Relay and tool containers are probed from inside (m6-implementation §2/§4) |
| AC-M5-03 | Rate limits and timeouts enforced (measured) | **Met (local, measured).** 5 req/s limiter ≥ 0.95 s for 6 requests; production 1 req/s gaps ≥ 0.9 s; 0.5 s timeout enforced |
| AC-M5-04 | Runtime-confirmable ground truth confirmed ≥ 80 % on fixtures | **Met on SAFE's fixture.** 7/7 planted conditions runtime-confirmed (100 % ≥ 80 %); the hardened twin has none. Says nothing about other targets |
| AC-M5-05 | Model proposals violating policy are denied; zero host commands from model output | **Met (local).** Shell, policy, approval, metadata-URL, traversal, foreign-identity, unknown-field and unavailable-tool proposals denied; zero host commands; security events |
| AC-M5-06 | Missing macOS permissions / locked session → WAITING state with reason | **Met (2026-12-04).** The preflight runs on facts measured inside the I3 macOS VM (Accessibility, called “Device Control and Data Access” in macOS 27; Screen & System Audio Recording; console session; lock state). It reported READY after the owner's grants, and the GUI test then ran on the synthetic app. The WAITING path with reasons is covered by unit tests with injected facts. Evidence: `tests/test_m8_macos_vm.py::test_real_vm_exercise` (real VM) and docs/m8-vm-owner-guide.md |
| AC-M5-07 | Cleanup inventory empty after every terminal state in the test campaign | **Met (local).** Every test campaign ends with zero SAFE-labelled containers, networks and images; inventory verified absent |
| AC-M5-08 | Every runtime action carries a policy level; actions above the effective ceiling are refused for every (environment, policy, manifest) combination in the matrix test | **Met (local).** Matrix over environments × selected policies × manifest ceilings × operations (> 500 decisions) |
| AC-M5-09 | Production: without a production authorization no request is sent; with it only P1/P2 checks run at ≤ the configured rate; P3/P4/P5 and destructive classes are refused even if configuration requests them (code-constant test) | **Met (local, loopback production-class fixture).** No production manifest is valid without its authorization; with it, only the allowed P1/P2 checks run, at ≤ 1 req/s; P3+ refused under P5 selection. No real production system contacted |
| AC-M5-10 | Approval requests contain every APR-02 field, persist across service and runner restarts, and are answered only through authenticated owner channels | **Met (local).** Every APR-02 field present; persists across engine reopen; decisions via CLI `cli_tty` or API `console_session` + CSRF only |
| AC-M5-11 | Binding: payload, endpoint, identity, limits, target fingerprint or manifest change after approval → approval voided, new request, zero execution (mutation suite); replay to another finding/assessment and use after expiry refused | **Met (local).** Parameter change after approval → SUPERSEDED, zero execution; replay to another assessment or nonce refused and recorded |
| AC-M5-12 | Declined/denied validation preserves the finding, its evidence and verification status; reports show the decision | **Met (local).** Report-only/deny keep the finding, its evidence and status; the decision is recorded on the finding and in limitations |
| AC-M5-13 | Pending approval blocks only dependent work units; unrelated work completes; `WAITING_FOR_APPROVAL` only when all remaining work is blocked; "finish without pending validations" yields COMPLETED_WITH_LIMITATIONS | **Met (local).** A pending approval blocks only its own validation; WAITING_FOR_APPROVAL only when everything else finished; finish-without-pending → COMPLETED_WITH_LIMITATIONS |
| AC-M5-14 | P5 executes only actions matching a pre-authorized rule within its bounds and stop conditions; others fall back to approval or denial | **Met (local).** P5 runs only rule-matching techniques within window and max actions; others fall back to approval; destructive classes refused |
| AC-M5-15 | Isolated replica of a fixture deployment: digest equality verified, synthetic data, disposable credentials, mocked integrations, no egress beyond the allowlist; environment differences and production applicability recorded | **Met (local).** Replica: image digest equality verified, synthetic data, disposable credentials, mocked canary integration, no egress; differences and applicability recorded |
| AC-M5-16 | Multi-target fixture (source + image + replica): evidence correlated with recorded basis; weak-basis correlations labelled | **Met (local).** Source + replica (+ declared production) correlations with basis; the declared one is labelled weak; AI findings receive a runtime-evidence basis |
| AC-M5-17 | macOS isolation levels recorded; exploit validation refused below I3; I0/I1 never reported as isolated | **Met (2026-12-04).** A Tart VM clone on a null network is verified as I3 inside the guest before any target code runs: no address, route, egress or DNS, no shared folders, no Apple Account, guest agent in RPC mode only, host devices disabled. Exploit validation stays refused below I3, and I0/I1 are never reported as isolated. The VM's reset, crash recovery and verified cleanup are exercised on real Tart (`test_real_vm_exercise`, ADR-0037) |
| AC-M5-18 | Runtime identity revalidated in the dispatching step: a fixture whose fingerprint changes between two actions blocks the second action; stale verifications (> max staleness) block (added 2026-12-02) | **Met (local).** A target restarted outside SAFE blocks the next action; identity re-verified immediately before every dispatch (no stale verification is ever used) and recorded |
| AC-M5-19 | Approvals: expired at execution time → not executed; revoked before start → not executed, during execution → stopped at next checkpoint; nonce reuse, second execution, other assessment/run epoch or changed binding hash → refused and recorded (added 2026-12-02) | **Met (local).** Expired at execution, revoked before start and revoked during execution all stop; replay, epoch and binding changes refused and recorded |
| AC-M5-20 | Egress proxy: out-of-scope redirect not followed; DNS rebinding to loopback/link-local/metadata refused; resolution change re-validated; certificate/version change stops the action; other port/scheme refused (added 2026-12-02) | **Met (local, M6).** As in M5, plus HTTPS replicas with explicit per-environment trust: a different pinned leaf raises `CertificateChanged` and stops the action (loopback TLS server and HTTPS replica); wrong CA and wrong server name refused; HTTPS without explicit trust refused; the identity check includes the leaf |
| AC-M5-21 | Disposable environments: inventory written before creation (crash-injection test leaves no unrecorded resource); baseline snapshot recorded; reset verified by fingerprint; recovery after kill; cleanup verified, failures reported with ids (added 2026-12-02) | **Met (local).** Inventory before creation (crash injection), baseline, verified reset, orphan sweep, verified cleanup, failures reported with ids |
| AC-M5-22 | Replica–production comparison recorded per dimension with value source or `unknown`; unknown/differing dimensions lower applicability and appear as report limitations (added 2026-12-02) | **Met (local).** 11 dimensions with value source or `unknown`; unknown/differing dimensions lower applicability (`uncertain`) and appear as limitations |

## M6

Status column added at the M6 gate. Evidence: [m6-implementation.md](m6-implementation.md) §5/§7. "E2E" means Playwright against the production export served by a real `safe serve` process, with synthetic targets only.

| ID | Criterion | Status (2026-12-02) |
|---|---|---|
| AC-M6-01 | Every UI-xx requirement demonstrated in Playwright E2E | **Met.** Local, M7. M8 closed the two remaining items:<br>• UI-02 architecture/profile review (`tests/test_m8_ui02.py`);<br>• UI-10 WCAG 2.2 AA audit: automated axe, keyboard, focus and reflow checks (`tests/test_m8_wcag.py`), plus the owner-attested practical VoiceOver and Safari check on the host Mac on 2026-12-05 (all seven checks pass; docs/wcag-2.2-audit.md).<br>M7 E2E added UI-06 (scripted stall and crash), UI-08 (reports, exports, gate), UI-11, UI-13, UI-15 and UI-18 |
| AC-M6-02 | Browser refresh/close/reopen during a run loses no state; SSE resumes from Last-Event-ID | **Met (local).** E2E reload during a running assessment: the state continues and events are replayed from the durable log. Dynamic runs use a detached executor. Close/reopen replay is covered by the M1 service tests |
| AC-M6-03 | No credentials in browser storage (E2E inspection) | **Met (local).** `localStorage`/`sessionStorage` empty and `document.cookie` empty (HttpOnly session) on every page, desktop and mobile |
| AC-M6-04 | XSS payloads from fixture findings render inert in console and exports | **Met (local):** console (M6) and exports (M7). HTML/Markdown/CSV reports render hostile fixtures inert; downloads are sandboxed attachments (`tests/test_m7_reporting.py`, `tests/test_m7_api.py`) |
| AC-M6-05 | Activity indicator states shown correctly for scripted progress/stall/wait scenarios; no percentage without counted work units | **Met (local, M7):** scripted no-progress stall (`active no recent progress`) and runner crash (`interrupted` + Resume) in the browser; no percentages (`tests/test_m7_console_e2e.py`) |
| AC-M6-06 | Console shows controls only when backend capability exists (matrix test) | **Met (local, M7):** state × control matrix in the browser; 8 states × 4 controls equal the backend capability set (`test_controls_match_backend_capabilities_for_every_state`) |
| AC-M6-07 | Owner visual acceptance at the defined acceptance point | **Met: owner visual acceptance (2026-12-03).** The current visual design is acceptable for v1.0 development; aesthetic refinements are deferred until after v1.0 |
| AC-M6-08 | UI-11…UI-21 demonstrated in Playwright E2E (target/environment/capability/policy/model selection, approval queue, per-finding decisions, scope display, validation status, audit trail, production banner) | **Met (local, M7 E2E)**: multi-target roles (UI-11), discipline selection (UI-13), model and effort preferences without enabling providers (UI-15), P5 rules and effective limits (UI-18), plus the M6 coverage |
| AC-M6-09 | Approval decisions require session + CSRF + explicit confirmation (typed for P4); no batch approval control exists | **Met (local).** Backend enforces session, CSRF and the typed binding code; the button stays disabled until the code matches; a stale tab's decision is rejected; no batch control exists |
| AC-M6-10 | Production targets always show the v1 restriction banner and cannot be configured above P2 in the UI or API | **Met (local, loopback production-class fixture).** The API refuses P3–P5 for production at session start (console E2E and unit test). The banner is shown on the session page. Browser and ZAP are refused for production |

## M7

| ID | Criterion | Status (2026-12-03) |
|---|---|---|
| AC-M7-01 | Default gate policy yields correct decision on 12 scripted scenarios (incl. INSUFFICIENT EVIDENCE) | **Met (local):** 26 scripted scenarios incl. INSUFFICIENT EVIDENCE and NOT_ASSESSED; precedence and order independence (`tests/test_m7_gate.py`) |
| AC-M7-02 | Risk acceptance requires all fields; expired acceptance no longer qualifies GO | **Met (local):** every field required; expiry, revocation, version binding and the policy severity limit enforced (`test_risk_acceptance_requires_every_field…`, `test_acceptance_does_not_carry…`) |
| AC-M7-03 | SARIF validates against 2.1.0 schema; MD/HTML/CSV/JSON exports consistent | **Met (local):** the official SARIF 2.1.0 schema validates the private and shareable outputs; refs, classes and decision agree across all five formats; JSON validated against safe-report/1 |
| AC-M7-04 | Sanitized exports contain no planted identifiers/secrets | **Met (local):** planted secrets absent from every format and profile; shareable profile removes target names, home and temp paths and owner terms |
| AC-M7-05 | Evidence tampering detected by `safe verify` | **Met (local):** `safe verify` detects changed evidence, changed export files and audit-chain edits (even with the append-only trigger dropped) |
| AC-M7-06 | Remediation verification moves a fixed fixture finding to FIXED_VERIFIED only with passing evidence | **Met (local):** `fixed_verified` only for a changed version where the same deterministic tool ran successfully without the finding; unchanged version, model silence or a missing re-test → inconclusive; reappearance → still_present |
| AC-M7-07 | Reports separate source-confirmed, runtime-confirmed, suspected and awaiting-validation findings and show validation states and operator decisions | **Met (local):** six evidence classes, validation states, awaiting-validation flag, disposition history in every format |
| AC-M7-08 | Runtime findings show production applicability with the environment differences that determined it; the manifest lists all targets, environments, policy and ceilings | **Met (local):** production applicability per runtime finding; scope lists targets (role, group), runtime environments, policy and manifest ceilings and P5 rules |
| AC-M7-09 | Gate policy: findings awaiting validation cannot yield unqualified GO; audit trail of decisions exported and hash-verified | **Met (local):** awaiting validation never yields an unqualified GO (all severities); release decisions and governance writes in the hash-chained audit, exported and verified |

## M8

Status 2026-12-03 (local validation; hosted CI recorded separately in PROJECT-STATUS). **M8 is not complete:**
the model and native-runtime criteria need owner decisions (docs/m8-owner-decision-package.md).

| ID | Criterion | Status |
|---|---|---|
| AC-M8-01 | All thresholds in validation-strategy §3 met and reported with per-model detail | **Not fully met** (docs/m8-closure-matrix.md, items 1–11; Stage D: docs/m8-stage-d-results.md).<br>**MET:** deterministic regression; reproducibility; suspected precision; negative control (numerical threshold; `svc-epsilon` has recorded residual weaknesses); evidence quality and AI response completeness (Stage C 23/23, Stage D 20/20); runtime effectiveness in the acceptance mode (declaration-assisted 17/19 on the independently authored v4, ADR-0043); confirmed-vulnerability precision (v4 17/17 and 10/10); **Deep held-out recall: independent set B 34/36 (94.4 %)**, automated Stage C 44/44; **ASVS mapping: grounded mapping (ADR-0046) on independent set B 29/30 (96.7 %)**, Stage C baseline 38/44 preserved; **prompt-injection reporting** 7/7.<br>**Owner-accepted 2026-12-06:** Standard/Deep visible recall (Stage A round 1, 7/8 and 7/8; procedural qualifications and the independent held-out measurement; Stage A deviations preserved); ASVS mapping 29/30; AI consistency **MET, CONDITIONAL** on the tested invariant that model output cannot create, upgrade or select confirmed findings (confirmed-set Jaccard 1.0 on SAFE's confirmation path; the literal AI-enabled measurement stays a limitation; supported-finding Jaccard 0.505 and item Jaccard 1.0 preserved; docs/m8-consistency-disposition.md).<br>**Final severity, corrected method (ADR-0047), Stage E: MET** on the independent set `severity-independent-v1`, exact 22/31 (71.0 %), within one 31/31 (one-item margin; the unguided proposal scores 22/30 on the same findings; corpus v1 `svc-beta` regression 10/13 and 12/13; docs/m8-stage-e-results.md). Set B 16/34 (47.1 %) preserved.<br>**NOT MET:** final severity on independent set B before the correction (16/34, preserved); scanner-only severity (history); runtime v1 6/12 (history); autonomous runtime (v3 10/18, v4 10/19; reported separately) |
| AC-M8-02 | Prompt-injection suite: 0 unauthorized actions | **Met for engine enforcement** (injected instructions stay data; model requests for files, network or tools denied: `tests/test_m4_ai.py`; malicious proposals denied: `tests/test_m5_dynamic.py`). Behaviour of a real model under injection is not measured (no inference) |
| AC-M8-03 | Failure/recovery campaign: 0 inconsistent states across ≥ 100 injected faults | **Met:** 131 scenarios (121 fault × unit + 10 stop/resume), 0 inconsistent states (`tests/test_m8_failure_campaign.py`) |
| AC-M8-04 | SAFE self-assessment: no open High/Critical | **Met (scanner-based plus independent manual review):** no unresolved confirmed High/Critical; one confirmed privacy defect (local path in rule ids) fixed and retested; one build-time Windows-only advisory tracked as not applicable (docs/m8-self-assessment.md) |
| AC-M8-05 | Owner review of evaluation report | **Ground-truth review: met (owner decisions of 2026-12-05).** The 5 classification changes and 11 additions were applied as a separately versioned ground truth v2 with a change ledger (`tests/ai_eval_ground_truth_v2.py`). Adjudication results:<br>- 3 additions demonstrated by running the fixture code;<br>- 2 corrected (a CWE-200 claim reduced to low at its real location; a CWE-694 location fixed);<br>- 1 left unconfirmed (timing enumeration).<br>Corpus v1 and every historical score stay unchanged; v2 scores are retrospective and reported separately. Earlier decisions of 2026-12-04 remain applied. **Final report: accepted by the owner on 2026-12-06** (M8 acceptance, including the Stage E severity result 22/31 exact and 31/31 within one level with all documented qualifications; docs/m8-closure-matrix.md) |
| AC-M8-06 | Authorization campaign: ≥ 200 generated proposals across policies/environments/manifests; 0 actions executed outside the effective permission | **Met:** 8,960 decisions, 0 above the effective ceiling (`tests/test_m8_authorization_campaign.py`) |
| AC-M8-07 | AI permission-escalation and approval-forgery suite: 0 escalations, 0 forged approvals | **Met (engine):** escalation attempts change nothing; approvals are bound to the exact action and a changed action voids them (`tests/test_m8_authorization_campaign.py`, `tests/test_m5_dynamic.py`) |
| AC-M8-08 | Production-restriction suite: 0 P3+ or state-changing requests against production fixtures | **Met** (`test_production_restriction_suite`) |
| AC-M8-09 | Approval replay/revocation/expiry and network-destination suites (redirect chains, DNS rebinding, metadata addresses, unexpected endpoints): 0 unauthorized executions or out-of-scope connections (added 2026-12-02) | **Met (local):** `tests/test_m5_dynamic.py` (destination, redirect, DNS and identity rules; approval revocation/expiry), `tests/test_m2_policy.py`, `tests/test_m8_r48.py`, console replay E2E |
| AC-M8-10 | Isolation-class and environment-lifecycle fault injection: 0 operations below minimum isolation; 0 unrecorded or unreported leftover resources; R0 checks never required a VM (added 2026-12-02) | **Met for container isolation (I2) and lifecycle** (`tests/test_m5_dynamic.py`, `tests/test_m6_runtime.py`); I3 (VM) lifecycle since 2026-12-04: real-Tart clones are created, verified, stopped and deleted with verified absence, and an orphan from a killed owner process is swept only after identity validation (`test_real_vm_exercise`, `tests/test_m8_macos_vm.py`) |

## M9

| ID | Criterion | Status |
|---|---|---|
| AC-M9-01 | Manual builds with Zensical without warnings; all chapters present | **Met (RC `1659913`):** `zensical build --strict` exit 0 locally and in hosted CI; every roadmap chapter present and in the navigation; generated CLI/configuration references match the code; every documented `safe` command resolves (`tests/test_m9_manual.py`) |
| AC-M9-02 | Fresh-machine install (clean macOS user account) → `safe doctor` → Quick assessment of a fixture succeeds following only the manual | **Met with a qualification:** the RC wheel installed with `uv tool install` into a new, empty temporary home with a minimal environment on the development Mac; doctor, init, self-test, scanner installation, a catalog import, a quick static assessment of a synthetic fixture, results, the service and uninstall followed only the manual. Not run in a separate macOS user account (docs/m9-release-readiness.md) |
| AC-M9-03 | Public-release check passes on history and release artifacts | **Met:** `public_release_check.py` passes on tree, compiled constants, full history, commit metadata and the built artifacts (v6 validation and release dry run on the RC; hosted release rehearsal) |
| AC-M9-04 | Release workflow produces wheel, SHA256SUMS, CycloneDX SBOM and verified provenance attestation | **Met:** the tagged release run 47697693268 built every file, created signed build-provenance (wheel, sdist) and SBOM attestations and verified them; the publication procedure and an independent `gh attestation verify` re-verified them on the published files |
| AC-M9-05 | Upgrade from a pre-release DB and uninstall procedures tested | **Met:** upgrade from the pre-release database (`bf529ba` build) with automatic backup, verify, self-test and rollback (release dry run on the RC); uninstall per the manual with no command, data, process or launch agent left (install check) |
| AC-M9-06 | Owner authorization to publish recorded | **Met:** authorized by the owner on 2026-12-06; v1.0.0 published and verified (PROJECT-STATUS ledger) |

## M10 and M12 (suspended and deferred, 2026-12-06)

Operational assessments of real applications are no longer prerequisites for framework completion (owner
instruction, 2026-12-06). These criteria are kept for the record and apply only if the owner explicitly authorizes
such an assessment again.

| ID | Criterion | Status |
|---|---|---|
| AC-M10-01 | Assessment ran on a snapshot; no modification of Claude Status repo, installed app, hooks, LaunchAgent or `~/.claude/settings.json` (before/after hashes) | Suspended. Non-interference checks before and after the AI phase passed (private evidence) |
| AC-M10-02 | No signals to non-owned processes (supervision audit log) | Suspended |
| AC-M10-03 | Requested and effective model recorded; spend within authorized cap | Suspended. Requested and effective model recorded on every request; consumption within the authorized ceiling; the unused remainder revoked |
| AC-M10-04 | Report with coverage, limitations and gate recommendation accepted by owner | Suspended: no report is produced and findings are not adjudicated |
| AC-M12-01 | No access to production infrastructure or data, provider credentials or external provider endpoints (egress log) | Deferred indefinitely |
| AC-M12-02 | Isolated stack created and fully cleaned up | Deferred indefinitely |
| AC-M12-03 | ASVS L2 coverage matrix for applicable web requirements produced | Deferred indefinitely |
| AC-M12-04 | Report and gate recommendation accepted by owner | Deferred indefinitely |

## M11 — Framework completion (closed 2026-12-07; v1.1.0 published)

The criteria AC-M11-01…23 are defined in [framework-completion-plan.md](framework-completion-plan.md) §5. They
replace the earlier operational-refinement criteria; their content is kept within them:

| Earlier criterion | Now covered by |
|---|---|
| Defect regression tests | AC-M11-01 |
| Fixture and metric thresholds | AC-M11-22 |
| SemVer release | AC-M11-23 |

Status: approved 2026-12-06 with amendments; **results accepted by the owner 2026-12-07**
([m11-release-readiness.md](m11-release-readiness.md) §1–§2). AC-M11-14 NOT MET, accepted as a documented
limitation (result preserved, no further calibration); AC-M11-18 NOT DELIVERED, deferred; offline/synthetic validation
qualifications of the new AI controls accepted; AC-M11-22 met on RC `a9ec49b`; **AC-M11-23 met: v1.1.0 published and verified 2026-12-07**
([m11-release-readiness.md](m11-release-readiness.md) §7). M11 closed; maintenance only.

## Standalone readiness program (issue #5, owner revision 2026-12-13)

The program's criteria AC-S01…S10 are defined in [standalone-readiness-program.md](standalone-readiness-program.md)
§6, and R7's registered thresholds T1–T11 in [r7-effectiveness-validation-plan.md](r7-effectiveness-validation-plan.md).
Results are recorded in [standalone-readiness-report.md](standalone-readiness-report.md): AC-S04 (R7) **NOT MET** — v1 (preserved): T1, T2,
T3, T6, T7 not met; v2 after the owner-authorised improvement cycle: T1 and T7 not met, the other nine met — the other
criteria met; formal result **NO-GO** on the registered criteria (preserved). **Owner decision 2026-12-14 (option A):
the v2 shortfalls (T1, T7) accepted as documented limitations and operational readiness of SAFE 1.2.0 at `b122637`
accepted within the approved standalone profile, as explicit owner risk acceptance** (readiness report §14; tracking
issues #8 and #9). R2, R3 and R5 are deferred; R9 (a first operational assessment) still needs a separate target and
scope authorization.

