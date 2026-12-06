# Requirements traceability matrix

Maps each requirement in [requirements.md](requirements.md) to design documents, delivering
milestone(s), acceptance tests in [acceptance-criteria.md](acceptance-criteria.md) and its status.

Status values: **Designed** (documented only) · **Partial** (some of it implemented; the rest
named) · **Implemented** (code exists; not yet independently verified) · **Verified (local)**
(implemented and covered by passing local tests; dates per row). Nothing is "Verified (CI)" yet:
hosted CI has not run.

| Req | Design reference | Milestone | Acceptance tests | Status (2026-12-02, M6) |
|---|---|---|---|---|
| ARC-01 | architecture §2, m1-implementation §2 | M1–M7 | AC-M1-10, AC-M8-05 | Partial — engine components separated (CLI, service, controller, runner, store, policy, supervision, adapters); standards/findings/reporting/governance later |
| ARC-02 | architecture §1, ADR-0003, ADR-0014 | M1, M6 | AC-M6-01, AC-M6-06 | Verified (local) — one controller for CLI and API |
| ARC-03 | architecture §2 (profiles) | M1–M3 | AC-M3-01 | Partial — planner/adapters are technology-agnostic; profiles M3 |
| ARC-04 | scanner-strategy §4, ai §2, dynamic §2 | M3–M5 | AC-M3-01, AC-M4-01 | Partial — typed contracts + simulated adapters verified; real adapters M3–M5 |
| ARC-05 | architecture §1, ADR-0005 | M1 | AC-M1-10 | Verified (local) |
| NFR-04 | m3-implementation | M3 | AC-M3-03 | **Verified (local, M3)** — identical normalized findings across 3 runs |
| ARC-06 | architecture §3 (headless) | M1, M9 | AC-M1-10 (Linux CI) | Implemented — Linux procfs/XDG paths present; **not executed** (CI pending) |
| ARC-07 | ADR-0003, local-hosting §4 | M6, M9 | AC-M9-02 | Partial — M1 page served by FastAPI, no Node at runtime |
| HOST-01 | local-hosting §1 | M1 | AC-M1-08 | Verified (local) |
| HOST-02/03 | local-hosting §1 | M1 | AC-M1-08 | Verified (local) — port configurable, conflicts reported (exit 6) |
| HOST-04 | local-hosting §3, local-api | M1 | AC-M1-07 | Verified (local) |
| HOST-05/06/07 | local-hosting §2, threat-model T1–T3 | M1 | AC-M1-07 | Verified (local) |
| HOST-08 | local-hosting §5 | M1 | AC-M9-02 | Implemented — no privileged code paths |
| HOST-09/10 | process-supervision §5, lifecycle §5 | M1, M6 | AC-M1-06, AC-M6-02 | Verified (local) — SSE replay, disconnects, service kill/restart; console reload during a run (E2E); detached dynamic executor |
| HOST-11 | local-hosting §4, console-operations | M6, M9 | AC-M9-05 | Partial — `safe console` / `safe console stop` (one command each) and start/stop/restart implemented; upgrade/uninstall M9 |
| HOST-12 | local-hosting §5 | M9 | AC-M9-05 | Designed — no LaunchAgent; no auto-start at login |
| HOST-13 | cli-reference | M1 | AC-M1-10 | Verified (local) |
| UI-01…UI-10 | web-console-design, ADR-0026, m6-implementation | M6 | AC-M6-01…07 | **Verified (local, M8).** M8 added UI-02 (detected architecture, applicability profile and baseline selection in the wizard; `tests/test_m8_ui02.py`) and UI-10 (WCAG 2.2 AA audit: axe-core on every route, light/dark, 1280/320 px, plus scripted keyboard/focus/reflow checks and a manual review; docs/wcag-2.2-audit.md, `tests/test_m8_wcag.py`; owner VoiceOver and Safari check passed 2026-12-05).<br>M7 added: release decision and exports (UI-08); per-discipline selection; scripted stall and crash indicators (UI-06; E2E); state × control matrix (E2E); editable validated settings (UI-09) |
| UI-11…UI-21 | web-console-design §9, ADR-0026 | M6 | AC-M6-08…10 | **Verified (local, M7 E2E):**<br>• UI-11: multi-target groups with roles;<br>• UI-13: per-discipline selection;<br>• UI-15: model and effort preferences saved, providers never enabled from the browser;<br>• UI-18: scope panel with ceilings, effective policy, P5 rules and expiry countdown;<br>• UI-16/17/19/20/21 as in M6.<br>Partial: UI-12 (replica differences shown after provisioning); UI-14 risk statements minimal |
| LC-01/02 | assessment-lifecycle §1–2, ADR-0013 | M1 | AC-M1-01 | Verified (local) |
| LC-03 | assessment-lifecycle §4 | M1 | AC-M1-02 | Verified (local) |
| LC-04 | assessment-lifecycle §4–5 | M1 | AC-M1-05 | Verified (local) |
| LC-05 | process-supervision §4 | M1 | AC-M6-05 | Verified (local) — heartbeats, progress timestamps, stall indicator |
| LC-06 | process-supervision §2 | M1 | AC-M1-04 | Verified (local) |
| LC-07/08 | process-supervision §3 | M1, M4 | AC-M1-03, AC-M4-07 | Verified (local) for M1 workers; model processes M4 |
| LC-09/10 | process-supervision §5, lifecycle §6 | M1 | AC-M1-05 | Verified (local) |
| LC-11 | process-supervision §6 | M1 | AC-M1-10 | Verified (local) — Deep lock, capacity, bounded worker pool |
| LC-12 | process-supervision §3, ADR-0022, known-limitations | M4 | AC-M4-07 | Partial (M4) — local Claude Code process group terminated via validated identity (stub test < 10 s); provider-side cancellation of an in-flight request is not guaranteed and is documented; API requests end at their timeout |
| AI-01/02 | ai §2, §5, §6, ADR-0022, m4-implementation | M4 | AC-M4-01 | **Verified (local, M4)** — per-role provider/model/effort routes; strict JSON-Schema responses; versioned prompts with pinned hashes; persistent sessions, work units, checkpoints, resume, crash reconciliation; chunked context with limits (fake, manual, stub and mocked-SDK providers only) |
| AI-03 | ai §4, §7, ADR-0022 | M4, M7 | AC-M4-04, AC-M4-09, AC-M7-06 | Partial — engine-enforced: no tools for models, proposals recorded/denied, output validation, evidence verification, independent challenge, alternative challenge model (Verified local, M4); remediation verification M7 |
| AI-04/05 | ai §3.2–3.3, ADR-0006, ADR-0016, ADR-0022 | M4 | AC-M4-01, AC-M4-04 | Implemented, **disabled** — unmodified-binary adapter and API adapter verified only against a local stub and an SDK-shaped fake (no live run); no credential handling; live use is an owner decision at the M4 gate (D5) |
| AI-06 | ai §3.5, ADR-0016, ADR-0023, ai-billing-policy | M4 | AC-M4-06, AC-M1-11 | **Verified (local, M4)** — pre-request authorization, default USD 0, budgets, ledger |
| AI-07 | ai §3.4, ADR-0022 | M4 | AC-M4-02, AC-M4-03, AC-M1-11 | **Verified (local, M4)** — effective model recorded; mismatch discards the response and waits; unavailable model waits; no fallback (argv and API-call assertions) |
| AI-08 | ai §4, ADR-0022, ai-data-disclosure-policy | M4 | AC-M4-04, AC-M4-05 | **Verified (local, M4)** — agent files/hooks excluded, secrets redacted (100 % on fixture), delimiters neutralized, empty cwd + allowlisted env + `--safe-mode`/no tools for Claude Code (stub) |
| BILL-01…04, 07 | requirements §3.5a, ADR-0016 | M1 (rules), M4 (providers) | AC-M1-11, AC-M4-06 | Verified (local) with synthetic configurations |
| AI-09…12 | ADR-0022/0025, ai-data-disclosure-policy, m4-implementation | M4, M5 | AC-M4-05, AC-M4-11…14 | **Verified (local)** — M5 refinement: model agreement → `model_corroborated` (never source support); evidence basis reports model, source and runtime evidence separately |
| BILL-09 | ADR-0023, ai-billing-policy | M4 | AC-M4-06, AC-M4-15 | **Verified (local, M4)** — ledger with estimate / provider-reported / verified (always empty) |
| BILL-05/06 | requirements §3.5a | M1, M4 | AC-M1-11, AC-M4-02/03 | Verified (local) — substitution detection; fallback is a schema invariant |
| BILL-08 | requirements §3.5a, ADR-0023 | M1, M4, M7 | AC-M1-11, AC-M4-06 | Verified (local, M4) — enforcement statement in every status, ledger and API view; report rendering M7 |
| INT-01 | requirements §3.5b, ADR-0022 | M1, M4 | AC-M1-11, AC-M4-01 | **Verified (local, M4)** for offline and manual modes; Claude Code and API adapters implemented but disabled and not live-validated |
| INT-02 | requirements §3.5b, ADR-0022 | M1+ | AC-M1-11 | Verified (local, M4) — no credential code; Claude Code env strips credentials; API key read from a named environment variable at call time and never stored (test asserts absence from ledger/evidence) |
| INT-03 | requirements §3.5b, ADR-0016, ADR-0022 | M4 | — | Implemented (documentation): no approval claim; D5 decided by the owner at the M4 gate |
| INT-04 | requirements §3.5b | M1, M4 | AC-M1-11, AC-M4-01 | Verified (local) — every M4 test uses the fake, manual, a local stub or an SDK-shaped fake |
| DYN-01…06 | dynamic-testing-architecture, ADR-0024/0025/0027/0028, m5/m6-implementation | M5, M6 | AC-M5-01…07 | **Verified (local, M6)** for web/API targets in container_i2 replicas (HTTP and HTTPS) and loopback staging-class fixtures: manifest-gated typed operations, egress blocked and logged (http, containers, relay, **browser and ZAP**), rate limits and timeouts measured, cleanup verified. Native macOS runtime not available (no I3 VM) |
| TGT-01…08 | targets-and-testing-policies §2, §6, ADR-0017, ADR-0024 | M2–M5 | AC-M2-07/08, AC-M3-07, AC-M5-15/16/17 | Partial — isolated replicas (digest-pinned, synthetic data, disposable credentials, mocked integrations, comparison) and correlation **Verified (local, M5)**; native macOS (I3) runtime targets not available |
| CAP-01…05 | targets-and-testing-policies §1, §3, ADR-0018/0025/0028 | M2, M3, M5, M6 | AC-M2-07, AC-M3-08/09, AC-M5-08 | Verified (local, M6) for DAST passive/active (including **browser** `observe`/`dom_xss` and **ZAP** baseline/active scan), API security, IAST-style container instrumentation and exploit validation on replicas; fuzzing and AI adversarial suites NOT TESTED |
| POL-01…09 | targets-and-testing-policies §4, ADR-0018/0025 | M2, M5 | AC-M2-08, AC-M5-08/09/14 | **Verified (local, M5)** — enforcement at proposal and dispatch; matrix test; production gating (P1/P2, allowed checks, 1 req/s) against a loopback production-class fixture; P5 rules bounded; destructive classes refused |
| APR-01…10 | targets-and-testing-policies §5, ADR-0019/0025/0026 | M2, M5, M6, M7 | AC-M5-10…13, AC-M6-09 | **Verified (local, M6)** — persistent requests with full binding, typed confirmation, CLI and console channels (console queue E2E: approve with typed code, deny, report-only, revoke, stop; stale-tab conflict), dependent-work blocking; report rendering M7 |
| TGT-09/10 | targets-and-testing-policies §2.1, ADR-0024 | M2, M5 | AC-M5-18, AC-M5-22 | **Verified (local, M5)** — identity re-verified before each dispatch (restart blocks); 11-dimension replica comparison with value sources/unknown and applicability |
| APR-11…13 | targets-and-testing-policies §5.6, ADR-0025 | M2, M5 | AC-M5-19 | **Verified (local, M5)** — expiry, revocation before and during execution, nonce/replay/epoch/assessment refusal, atomic use records |
| NET-01…05 | targets-and-testing-policies §4.4, ADR-0024/0025/0027 | M2, M5, M6 | AC-M5-20 | **Verified (local, M6)** — per-hop checks, redirects never followed, DNS rebinding/resolution change, port/scheme/method refusal, server identity change flagged; no container has a route out (relay-only reachability); **HTTPS with explicit per-environment trust, SNI and leaf pinning; certificate change stops the action**. Staging/production HTTPS needs an explicit trust entry (system trust store not used) |
| ENV-01…05 | targets-and-testing-policies §2.7, ADR-0024/0027 | M2, M5, M6 | AC-M5-21 | **Verified (local, M6)** — write-ahead inventory (crash injection), baseline, verified reset, recovery/orphan sweep, verified cleanup and reported failures; relay and per-action tool containers included |
| ISO-01…03 | targets-and-testing-policies §2.6, ADR-0024, m5-isolation-architecture | M2, M5 | AC-M5-17 | Partial — container_i2 verified for web/API replicas; macOS I0–I3 rules enforced in policy (exploit validation refused below I3); I3 Tart VM provisioned and verified inside the guest (2026-12-04, `test_real_vm_exercise`); native exploit validation not implemented |
| AIDYN-01…04 | targets-and-testing-policies §7, ADR-0012/0025 | M4, M5 | AC-M4-09/10, AC-M5-05/08 | Partial — workflow, independent enforcement, escalation denial/logging and engine-only confirmation **Verified (local, M5)** with the deterministic synthetic provider; real-model proposals not exercised (inference disabled) |
| PROF-01…05 | macos-assessment-profile, scanner-strategy §5 | M3–M5, M10 | AC-M3-02, AC-M5-04, AC-M10-04 | Designed |
| STD-01…04 | standards-strategy, m2-implementation, m2-requirements-reconciliation | M2 | AC-M2-01…06, AC-M2-10, AC-M3-10/11 | **Verified (local, M2)** with official artifacts: ASVS 5.0.0 (AC-M2-01), CWE 5.0, CWE Top 25 2025 (membership), FIRST CVSS v4.0 tables and examples (AC-M2-03: 63/64 match, 1 proven page error), Top 10 2025, API Top 10 2023, WSTG 4.2, MASVS 2.1.0; SAFE-authored macOS and shell/launchd baselines: 1.2.1 implements the independent AC-M3-11 review and its final process-identity clarifications (change matrix; 1.1.0 and 1.2.0 archived and reproducible, ADR-0034); AC-M3-11 closed 2026-12-04; finding-level CWE validation from M3 (AC-M3-10) |
| DEP-01/02 | assessment-lifecycle §3 | M3–M5 | AC-M4-08, AC-M5-01 | Partial — depth phase sets implemented (simulated) |
| TOOL-01…03 | scanner-strategy, m3-implementation, ADR-0020/0021 | M3 | AC-M3-01…06 | **Verified (local, M3)** — adapter contract kit (failure ≠ clean), 7 adapters, tiers and deviations documented; real-scanner tests on synthetic fixtures |
| EVD-01…06 | evidence-and-data-model | M7 (schemas M1) | AC-M7-03…06, AC-M2-04, AC-M2-10 | **Verified (local, M7):** reports in 5 formats from one document, schema validation (safe-report/1; official SARIF 2.1.0 when installed), shareable redaction, `safe verify` tamper detection, remediation verification only with passing evidence (ADR-0029/0030) |
| TOOL-04/05 | m3-implementation §5, known-limitations | before operational assessments (M10/M12) | — | **TOOL-04 Verified (local, M7):** Git-history secret scanning through SAFE's hardened history view and the sandboxed `gitleaks-history` adapter; a hostile-repository test proves no target configuration executes (ADR-0032). **TOOL-05 Verified (local, M8; ADR-0033):** application dependencies (OSV-Scanner), OS packages in root filesystems and OCI layouts for Alpine/Debian/Ubuntu (`osv-os`, offline distribution databases), image runtime configuration, Dockerfile/Compose/Kubernetes/Terraform (`semgrep-iac`); vulnerable and hardened fixtures, unsupported ecosystems, stale/missing databases, malformed artifacts and scanner failure tested (`tests/test_m8_containers.py`). RPM/unknown distributions and Windows images: UNSUPPORTED (NOT TESTED) |
| EVD-07…09 | evidence-and-data-model §3a, ADR-0025 | M2, M5, M7 | AC-M5-12, AC-M7-07/08 | **Verified (local, M7):** reports separate the evidence classes, show validation states, operator decisions and production applicability; manifests list targets, environments, policy and ceilings |
| GATE-01…03 | ADR-0009, evidence model | M7 | AC-M7-01, AC-M7-02 | **Verified (local, M7):** deterministic versioned policy, precedence, risk acceptance, owner-only decisions, hash-chained audit (26 scripted scenarios; ADR-0030) |
| DATA-01/02 | evidence-and-data-model §7, local-hosting §6 | M1 | AC-M1-09 | Verified (local) |
| DATA-03 | evidence-and-data-model §7 | M1, M7 | AC-M7-04 | **Verified (local, M7):** redaction in every report profile; shareable profile; exports local-only (0700/0600, contained); retention/backup M9 |
| DATA-04 | threat-model T16 | M6/M7 | AC-M6-04 | **Verified (local, M7):** console (M6) and exports: HTML escaped with CSP and no scripts, Markdown escaped, CSV formula-neutralised; downloads sandboxed attachments |
| DATA-05 | — | M4 | — | Designed |
| PUB-01…03 | public-repository-governance | M0 (tool), M1 (CI), M9 | AC-M0-05, AC-M1-13, AC-M9-03, AC-M9-06 | Partial — check tool extended; CI defined; publication not authorized |
| RES-01 | resource-management | M1, M5 | AC-M1-12 | Partial — disk/concurrency/output; CPU/memory M3 |
| RES-02/03 | resource-management §4–5, runtime/keepawake.py | M5 | AC-M5-06 | Partial — assessment-scoped idle-sleep assertion (`caffeinate -i -w <pid>`, opt-in) implemented and tested; macOS permission/lock preflight implemented (WAITING reasons) and exercised on real guest facts in the I3 VM (AC-M5-06 met 2026-12-04); memory-pressure pausing not implemented |
| CLI-01 | cli-design | M1–M7 | AC-M1-10 | Partial — M1 commands |
| CLI-02 | cli-reference | M1–M7 | AC-M1-10 | Verified (local) for M1 commands |
| CI-01 | public-repository-governance §5, development | M1 | AC-M1-10 | Partial — local validation verified; workflow not yet run |
| VAL-01…03 | validation-strategy, ADR-0036, ADR-0040, m8-evaluation-report §3.7 | M1–M8 | AC-M8-01…05 | Partial. Engine test categories (unit, integration, security regression, failure injection). Held-out v1/v2 deterministic evaluation, AI corpus v1 with Stage A round 1 (preliminary), negative control v2, injection set v1, a scorer with one-to-one attribution and integrity checks, a ground-truth review matrix. ASVS mapping, consistency, injection rate and runtime effectiveness NOT MEASURED (Stage C plan; runtime replicas not built) **Update 2026-12-06 (Stage C/D):** ASVS mapping MET on the independent set (29/30, grounded mapping); Deep held-out recall MET (independent 34/36); final severity NOT MET on the independent set (16/34 exact); AI consistency INSUFFICIENT EVIDENCE in its literal form, 1.0 on the confirmation path; injection reporting 7/7; runtime effectiveness 17/19 (v4). See docs/m8-closure-matrix.md |
| DOC-01 | milestone-roadmap M9 | M9 | AC-M9-01 | Designed |
| NFR-03 | requirements §4 | M1 | AC-M8-03 | Implemented — startup reconciliation verified functionally; 10 s bound not timed |
| NFR-05 | requirements §4 | M1 | AC-M1-12 | Verified (local) |
| NFR-01/02/04 | requirements §4 | M1, M3, M8 | AC-M3-03, AC-M8-03 | Designed (not measured) |
