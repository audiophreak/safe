# Requirements traceability matrix

Maps each requirement in [requirements.md](requirements.md) to design documents, delivering
milestone(s) and acceptance tests in [acceptance-criteria.md](acceptance-criteria.md).
Status values: Designed (M0), Implemented, Verified. All entries are **Designed** at M0.

| Req | Design reference | Milestone | Acceptance tests |
|---|---|---|---|
| ARC-01 | architecture §2 | M1–M7 | AC-M1-10, AC-M8-05 |
| ARC-02 | architecture §1, cli-design §1, ADR-0003 | M1, M6 | AC-M6-01, AC-M6-06 |
| ARC-03 | architecture §2 (profiles) | M1–M3 | AC-M3-01 |
| ARC-04 | scanner-strategy §4, ai §2, dynamic §2 | M3–M5 | AC-M3-01, AC-M4-01 |
| ARC-05 | architecture §1, ADR-0005 | M1 | AC-M1-10 |
| ARC-06 | architecture §3 (headless) | M1, M9 | AC-M1-10 (Linux CI) |
| ARC-07 | ADR-0003, local-hosting §4 | M6, M9 | AC-M9-02 |
| HOST-01 | local-hosting §1 | M1 | AC-M1-08 |
| HOST-02/03 | local-hosting §1 | M1 | AC-M1-08 |
| HOST-04 | local-hosting §3 | M1 | AC-M1-07 |
| HOST-05/06/07 | local-hosting §2, threat-model T1–T3 | M1 | AC-M1-07 |
| HOST-08 | local-hosting §5 | M1 | AC-M9-02 |
| HOST-09/10 | process-supervision §5, lifecycle §5 | M1, M6 | AC-M1-06, AC-M6-02 |
| HOST-11 | local-hosting §4 | M9 | AC-M9-05 |
| HOST-12 | local-hosting §5 | M6 | AC-M9-05 |
| HOST-13 | cli-design §3 | M1 | AC-M1-10 |
| UI-01…UI-10 | web-console-design | M6 (foundation M1) | AC-M6-01…07 |
| LC-01/02 | assessment-lifecycle §1–2 | M1 | AC-M1-01 |
| LC-03 | assessment-lifecycle §4 | M1 | AC-M1-02 |
| LC-04 | assessment-lifecycle §4–5 | M1 | AC-M1-05 |
| LC-05 | process-supervision §4 | M1 | AC-M6-05 |
| LC-06 | process-supervision §2 | M1 | AC-M1-04 |
| LC-07/08 | process-supervision §3 | M1, M4 | AC-M1-03, AC-M4-07 |
| LC-09/10 | process-supervision §5, lifecycle §6 | M1 | AC-M1-05 |
| LC-11 | process-supervision §6 | M1 | AC-M1-10 |
| LC-12 | process-supervision §3 | M4 | AC-M4-07 |
| AI-01/02 | ai §2, §5, §6 | M4 | AC-M4-01 |
| AI-03 | ai §4, §7 | M4, M7 | AC-M4-04, AC-M7-06 |
| AI-04/05 | ai §3.2–3.3, ADR-0006 | M4 | AC-M4-01, AC-M4-04 |
| AI-06 | ai §3.5 | M4 | AC-M4-06 |
| AI-07 | ai §3.4 | M4 | AC-M4-02, AC-M4-03 |
| AI-08 | ai §4, threat-model T7/T9/T21 | M4 | AC-M4-04, AC-M4-05 |
| DYN-01…06 | dynamic-testing-architecture | M5 | AC-M5-01…07 |
| PROF-01…05 | macos-assessment-profile, scanner-strategy §5 | M3–M5, M10 | AC-M3-02, AC-M5-04, AC-M10-04 |
| STD-01…04 | standards-strategy | M2 | AC-M2-01…06 |
| DEP-01/02 | assessment-lifecycle §3 | M3–M5 | AC-M4-08, AC-M5-01 |
| TOOL-01…03 | scanner-strategy | M3 | AC-M3-01…05 |
| EVD-01…06 | evidence-and-data-model | M7 (schemas M1) | AC-M7-03…06, AC-M2-04 |
| GATE-01…03 | ADR-0009, evidence model | M7 | AC-M7-01, AC-M7-02 |
| DATA-01…05 | evidence-and-data-model §7, local-hosting §6 | M1, M7 | AC-M1-09, AC-M7-04 |
| PUB-01…03 | public-repository-governance | M0 (tool), M1 (CI), M9 | AC-M0-05, AC-M9-03, AC-M9-06 |
| RES-01…03 | resource-management | M1, M5 | AC-M5-03, AC-M5-06 |
| CLI-01/02 | cli-design | M1–M7 | AC-M1-10 |
| CI-01 | public-repository-governance §5 | M1 | AC-M1-10 |
| VAL-01…03 | validation-strategy | M1–M8 | AC-M8-01…04 |
| DOC-01 | milestone-roadmap M9 | M9 | AC-M9-01 |
| NFR-01…05 | requirements §4 | M1, M3, M8 | AC-M3-03, AC-M8-03 |
