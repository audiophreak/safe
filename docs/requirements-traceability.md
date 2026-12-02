# Requirements traceability matrix

Maps each requirement in [requirements.md](requirements.md) to design documents, delivering
milestone(s), acceptance tests in [acceptance-criteria.md](acceptance-criteria.md) and its status.

Status values: **Designed** (documented only) · **Partial** (some of it implemented; the rest
named) · **Implemented** (code exists; not yet independently verified) · **Verified (local)**
(implemented and covered by passing local tests; dates per row). Nothing is "Verified (CI)" yet:
hosted CI has not run.

| Req | Design reference | Milestone | Acceptance tests | Status (2026-12-02) |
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
| HOST-09/10 | process-supervision §5, lifecycle §5 | M1, M6 | AC-M1-06, AC-M6-02 | Verified (local) — SSE replay, disconnects, service kill/restart |
| HOST-11 | local-hosting §4 | M9 | AC-M9-05 | Partial — start/stop/restart implemented; upgrade/uninstall M9 |
| HOST-12 | local-hosting §5 | M6 | AC-M9-05 | Designed |
| HOST-13 | cli-reference | M1 | AC-M1-10 | Verified (local) |
| UI-01…UI-10 | web-console-design | M6 (foundation M1) | AC-M6-01…07 | Designed — status/event foundation and no-percentage activity indicator implemented |
| UI-11…UI-21 | web-console-design §9 | M6 | AC-M6-08…10 | Designed |
| LC-01/02 | assessment-lifecycle §1–2, ADR-0013 | M1 | AC-M1-01 | Verified (local) |
| LC-03 | assessment-lifecycle §4 | M1 | AC-M1-02 | Verified (local) |
| LC-04 | assessment-lifecycle §4–5 | M1 | AC-M1-05 | Verified (local) |
| LC-05 | process-supervision §4 | M1 | AC-M6-05 | Verified (local) — heartbeats, progress timestamps, stall indicator |
| LC-06 | process-supervision §2 | M1 | AC-M1-04 | Verified (local) |
| LC-07/08 | process-supervision §3 | M1, M4 | AC-M1-03, AC-M4-07 | Verified (local) for M1 workers; model processes M4 |
| LC-09/10 | process-supervision §5, lifecycle §6 | M1 | AC-M1-05 | Verified (local) |
| LC-11 | process-supervision §6 | M1 | AC-M1-10 | Verified (local) — Deep lock, capacity, bounded worker pool |
| LC-12 | process-supervision §3 | M4 | AC-M4-07 | Designed (no provider in M1) |
| AI-01/02 | ai §2, §5, §6 | M4 | AC-M4-01 | Designed — model adapter contract implemented |
| AI-03 | ai §4, §7 | M4, M7 | AC-M4-04, AC-M7-06 | Designed |
| AI-04/05 | ai §3.2–3.3, ADR-0006, ADR-0016 | M4 | AC-M4-01, AC-M4-04 | Designed — integration decided at M4 (D5) |
| AI-06 | ai §3.5, ADR-0016 | M4 | AC-M4-06, AC-M1-11 | Partial — authorization rules enforced in code; ledger M4 |
| AI-07 | ai §3.4 | M4 | AC-M4-02, AC-M4-03, AC-M1-11 | Partial — effective-model verification function; pause flow M4 |
| AI-08 | ai §4, threat-model T7/T9/T21 | M4 | AC-M4-04, AC-M4-05 | Designed |
| BILL-01…04, 07 | requirements §3.5a, ADR-0016 | M1 (rules), M4 (providers) | AC-M1-11, AC-M4-06 | Verified (local) with synthetic configurations |
| BILL-05/06 | requirements §3.5a | M1, M4 | AC-M1-11, AC-M4-02/03 | Verified (local) — substitution detection; fallback is a schema invariant |
| BILL-08 | requirements §3.5a | M1, M4, M7 | AC-M1-11 | Partial — honest enforcement note in decisions; report rendering M7 |
| INT-01 | requirements §3.5b | M1, M4 | AC-M1-11 | Partial — offline mode implemented; other modes M4 |
| INT-02 | requirements §3.5b | M1+ | AC-M1-11 | Verified (local) — no credential code; doctor never runs `claude` |
| INT-03 | requirements §3.5b, ADR-0016 | M4 | — | Implemented (documentation) |
| INT-04 | requirements §3.5b | M1 | AC-M1-11 | Verified (local) |
| DYN-01…06 | dynamic-testing-architecture | M5 | AC-M5-01…07 | Designed — manifest validation/expiry and runtime contract stand-in in M1; DYN-04/06 amended 2026-12-01 |
| TGT-01…08 | targets-and-testing-policies §2, §6, ADR-0017 | M2 (schemas), M3 (revision/artifact/image), M5 (runtime targets) | AC-M2-07/08, AC-M3-07, AC-M5-15/16/17 | Partial — schemas + invariants Verified (local, M2); operations from M3 (engine registers `source_repository` only) |
| CAP-01…05 | targets-and-testing-policies §1, §3, ADR-0018 | M2, M3, M5 | AC-M2-07, AC-M3-08/09 | Partial — capability catalogue and effective-plan computation Verified (local, M2); no capability runs yet |
| POL-01…09 | targets-and-testing-policies §4, ADR-0018 | M2 (schemas/invariants), M5 (enforcement) | AC-M2-08, AC-M5-08/09/14, AC-M6-10, AC-M8-06/08 | Partial — code ceilings and manifest-v2 invariants Verified (local, M2); runtime enforcement M5 |
| APR-01…10 | targets-and-testing-policies §5, ADR-0019 | M2 (schemas), M5 (workflow), M6 (console), M7 (reports) | AC-M2-07/08, AC-M5-10…13, AC-M6-09, AC-M7-09, AC-M8-07 | Partial — request/decision schemas and binding Verified (local, M2); no workflow |
| TGT-09/10 | targets-and-testing-policies §2.1 | M2 (schemas), M5 | AC-M2-09, AC-M5-18, AC-M5-22 | Partial — binding schema Verified (local, M2); enforcement M5 |
| APR-11…13 | targets-and-testing-policies §5.6 | M2 (schemas), M5 | AC-M2-09, AC-M5-19, AC-M8-09 | Partial — nonce/expiry/revocation/replay decision logic Verified (local, M2); workflow M5 |
| NET-01…05 | targets-and-testing-policies §4.4 | M2 (schemas), M5 | AC-M2-09, AC-M5-20, AC-M8-09 | Partial — destination policy and per-hop decision Verified (local, M2); proxy M5 |
| ENV-01…05 | targets-and-testing-policies §2.7 | M2 (schemas), M5 | AC-M2-09, AC-M5-21, AC-M8-10 | Partial — lifecycle/inventory invariants Verified (local, M2); operations M5 |
| ISO-01…03 | targets-and-testing-policies §2.6 | M2 (schemas), M5 | AC-M2-09, AC-M5-17, AC-M8-10 | Partial — risk classes and minimum isolation Verified (local, M2); enforcement M5 |
| AIDYN-01…04 | targets-and-testing-policies §7, ADR-0012 | M4 (proposals), M5 (execution) | AC-M4-09/10, AC-M5-08, AC-M8-07 | Designed |
| PROF-01…05 | macos-assessment-profile, scanner-strategy §5 | M3–M5, M10 | AC-M3-02, AC-M5-04, AC-M10-04 | Designed |
| STD-01…04 | standards-strategy, m2-implementation, m2-requirements-reconciliation | M2 | AC-M2-01…06, AC-M2-10, AC-M3-10/11 | **Verified (local, M2)** with official artifacts: ASVS 5.0.0 (AC-M2-01), CWE 5.0, CWE Top 25 2025 (membership), FIRST CVSS v4.0 tables and examples (AC-M2-03: 63/64 match, 1 proven page error), Top 10 2025, API Top 10 2023, WSTG 4.2, MASVS 2.1.0; SAFE-authored macOS and shell/launchd baselines imported (content review pending, AC-M3-11); finding-level CWE validation from M3 (AC-M3-10) |
| DEP-01/02 | assessment-lifecycle §3 | M3–M5 | AC-M4-08, AC-M5-01 | Partial — depth phase sets implemented (simulated) |
| TOOL-01…03 | scanner-strategy, m3-implementation, ADR-0020/0021 | M3 | AC-M3-01…06 | **Verified (local, M3)** — adapter contract kit (failure ≠ clean), 7 adapters, tiers and deviations documented; real-scanner tests on synthetic fixtures |
| EVD-01…06 | evidence-and-data-model | M7 (schemas M1) | AC-M7-03…06, AC-M2-04, AC-M2-10 | Partial — evidence metadata, hashing, content addressing; coverage rules (absence ≠ PASS, evidence-backed states, cross-assessment containment, explicit denominators, formula-safe CSV) Verified (local, M2); result producers M3–M5 |
| EVD-07…09 | evidence-and-data-model §3a, targets-and-testing-policies §2.3, §5.4 | M2 (schemas), M5, M7 | AC-M2-07, AC-M5-12, AC-M7-07/08 | Partial — finding targeting fields and applicability rating Verified (local, M2) |
| GATE-01…03 | ADR-0009, evidence model | M7 | AC-M7-01, AC-M7-02 | Designed — outcome verdict fixed to NOT_ASSESSED in M1 |
| DATA-01/02 | evidence-and-data-model §7, local-hosting §6 | M1 | AC-M1-09 | Verified (local) |
| DATA-03 | evidence-and-data-model §7 | M1, M7 | AC-M7-04 | Partial — redaction implemented; retention/backup/export M7/M9 |
| DATA-04 | threat-model T16 | M6/M7 | AC-M6-04 | Partial — CSP and text-only rendering on the M1 page |
| DATA-05 | — | M4 | — | Designed |
| PUB-01…03 | public-repository-governance | M0 (tool), M1 (CI), M9 | AC-M0-05, AC-M1-13, AC-M9-03, AC-M9-06 | Partial — check tool extended; CI defined; publication not authorized |
| RES-01 | resource-management | M1, M5 | AC-M1-12 | Partial — disk/concurrency/output; CPU/memory M3 |
| RES-02/03 | resource-management §4–5 | M5 | AC-M5-06 | Designed |
| CLI-01 | cli-design | M1–M7 | AC-M1-10 | Partial — M1 commands |
| CLI-02 | cli-reference | M1–M7 | AC-M1-10 | Verified (local) for M1 commands |
| CI-01 | public-repository-governance §5, development | M1 | AC-M1-10 | Partial — local validation verified; workflow not yet run |
| VAL-01…03 | validation-strategy | M1–M8 | AC-M8-01…04 | Partial — engine test categories (unit, integration, security regression, failure injection) |
| DOC-01 | milestone-roadmap M9 | M9 | AC-M9-01 | Designed |
| NFR-03 | requirements §4 | M1 | AC-M8-03 | Implemented — startup reconciliation verified functionally; 10 s bound not timed |
| NFR-05 | requirements §4 | M1 | AC-M1-12 | Verified (local) |
| NFR-01/02/04 | requirements §4 | M1, M3, M8 | AC-M3-03, AC-M8-03 | Designed (not measured) |
