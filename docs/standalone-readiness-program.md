# Standalone readiness program (issue #5, owner revision 2026-12-13)

*Status: executed 2026-12-13; candidate and results in [standalone-readiness-report.md](standalone-readiness-report.md).
SAFE stays **beta** until the owner formally accepts operational readiness. No real application is assessed under
this program (R9 suspended).*

## 1. Owner decision and objective

The owner's scope revision of 2026-12-13
([issue #5 comment](https://github.com/audiophreak/safe/issues/5#issuecomment-7676346064)) supersedes the
forward-looking scope of the 2026-12-10 readiness program and its hosted-CI approval restriction. Historical decisions,
evidence, releases, tags and attestations stay unchanged.

**Objective:** finish standalone SAFE as an independently usable, locally hosted application security assessment and
assurance platform, validated within an explicit, defensible **deterministic supported profile**.

**Boundaries:**

- SAFE is standalone. It has no Strix or other external AI/DAST-platform integration, dependency, shared runtime,
  configuration or credentials, no external report ingestion, no cross-tool deduplication and no consolidated
  external reporting (verified: no such code, dependency or configuration exists in the repository).
- The deterministic profile never invokes an LLM.
- Existing optional AI capabilities are kept within their documented limits and are not expanded (Option 4B).
- Existing bounded dynamic capabilities are kept where safe; they are not expanded and are not part of the
  supported profile's readiness claim.

## 2. Supported assessment profile (normative)

The profile below is what SAFE's readiness claim covers. Anything not listed is outside it.

| Area | Supported | Evidence |
|---|---|---|
| Platform | macOS on Apple silicon; Python 3.13/3.14 installed with uv; no administrator rights; nothing starts at login | install check, release dry run, hosted CI (macOS) |
| Targets | Local Git repositories (committed content), Git revisions, signed macOS artifacts (artifact checks), OCI image layouts and root filesystems | M2–M8 suites |
| Secrets | Gitleaks on the working tree and on SAFE's hardened Git-history view | M3, M7, R7 |
| Software composition | OSV-Scanner against SAFE's offline database for **PyPI, npm, Go, crates.io**; OS packages for **Alpine, Debian, Ubuntu** (`osv-os`). A database older than 7 days, or manifests of other ecosystems (RubyGems, Packagist, SwiftURL, …), make the result partial or NOT TESTED, never clean | M8, R6, R7 |
| SBOM | Syft, CycloneDX 1.7 | M3 |
| SAST | Semgrep CE with the pinned community rules for **Python, JavaScript/TypeScript, Bash**, SAFE's own rules (including the Swift/Objective-C pack, with its accepted AC-M11-14 limitation); Bandit for Python; ShellCheck | M3, M8, M11, R7 |
| Infrastructure as code | Dockerfile, Docker Compose, Kubernetes manifests, Terraform (`semgrep-iac`); image runtime configuration | M8, R7 |
| SAFE native checks | macOS Info.plist, launchd jobs, shell scripts (SAFE-authored baselines 1.2.1) | M3 |
| Standards | Official catalogs imported from hash-pinned artifacts (ASVS 5.0.0, CWE 5.0, CWE Top 25 2025, FIRST CVSS v4.0, Top 10 2025, API Top 10 2023, WSTG 4.2, MASVS 2.1.0). **Requirement-level ASVS 5.0.0 verification (R4)** for the 23 requirements that have a SAFE method: FAIL from deterministic findings, at most PARTIALLY VERIFIED from clean scans; the other 322 requirements NOT TESTED with a stated reason. Finding CWEs validated against the pinned CWE release; CVSS only from publisher vectors | R4, R7 |
| Findings and governance | Evidence classes, severity, dispositions, risk acceptance, remediation verification by re-test evidence, evidence-based release gate, hash-chained audit | M7, R7 |
| Reports | JSON (safe-report/1), SARIF 2.1.0, Markdown, HTML, CSV from one canonical document; shareable redaction; `safe verify` | M7, R7 |
| Interfaces | `safe` CLI and SAFE Console on 127.0.0.1 (WCAG 2.2 AA audited) | M6–M8 |
| Operations | Install, upgrade with automatic migration backup, rollback refusal and restore, backup/verify/restore, controlled purge, uninstall; scanner sandbox (Seatbelt) with enforcement probe; resource limits; crash recovery | M1, M9, M11 |

**Retained, optional, outside the readiness claim:** AI architecture review, threat modelling, white-box review and the
independent challenge (owner-authorized providers; disclosure and billing controls; offline/synthetic evidence for
the M11 controls; live effectiveness measured only in M8); bounded dynamic testing of SAFE-built container replicas
with the containerized browser and OWASP ZAP; native macOS observation in a disposable I3 VM.

**Deferred (not implemented, never reported as passed):** autonomous AI penetration testing; adaptive model-directed
runtime testing (AC-M11-18, R5); advanced DAST and API penetration testing; advanced authenticated browser workflows
(R3); multi-service dynamic runtime expansion (R2); attack-chain analysis; fuzzing and IAST; additional AI providers;
local LLM integration; native macOS dynamic and native iOS expansion; external report ingestion; cross-tool
correlation; automated remediation; PDF reports; enterprise multi-user functionality; Linux and Windows support.

## 3. Readiness workstreams (issue #5)

| Workstream | Revised scope | Status |
|---|---|---|
| R1 Requirements and architecture reconciliation | Supported profile and exclusions; README, ledger, classifier (Beta), manual, roadmap, acceptance records reconciled; staged branch `603fb65` reviewed and reused (its 2026-12-10 hosted-CI restriction and pending R2/R3/R5 framing superseded) | Completed (this document, §4–§6) |
| R2 Multi-service runtime | Formally deferred | Deferred |
| R3 Authenticated web/API workflows | Formally deferred | Deferred |
| R4 Standards verification | Requirement-level ASVS 5.0.0 verification from deterministic evidence; SAFE-authored, versioned method inventory, independently reviewed (2 passes, all findings resolved) | Completed |
| R5 Governed model-directed assessment | Formally deferred (AC-M11-18 stays NOT DELIVERED) | Deferred |
| R6 Toolchain coverage and provenance | Pinned, hash-verified tools and data; application-database freshness; unmatched ecosystems; stale-interpreter detection and repair; clear unsupported results | Completed |
| R7 Independent effectiveness validation | Pre-registered plan, isolated author, frozen held-out set, single run | v2 after the owner-authorised improvement cycle: **9 of 11 met; T1 and T7 NOT MET** (report §6.2). v1 executed once; **6 of 11 thresholds met, T1, T2, T3, T6, T7 NOT MET** (results preserved; report §6) |
| R8 Formal readiness evaluation | Candidate, consolidated validation, hosted CI, release rehearsal, GO/NO-GO | Completed twice. Candidate `b122637` (after the improvement cycle): formal result **NO-GO** on the registered criteria (R7 v2 T1, T7); **owner decision 2026-12-14: option A, the two shortfalls accepted as documented limitations and operational readiness of 1.2.0 at `b122637` accepted (explicit risk acceptance; report §14)**. Candidate `5743ea2`: NO-GO, accepted by the owner 2026-12-13 |
| R9 First operational assessment | Not executed | Readiness accepted 2026-12-14; still suspended until a separate target and scope authorization |

## 4. Classification of requirements (requirements-traceability.md families)

Classes: **CV** completed and verified · **RO** required and outstanding · **DF** explicitly deferred ·
**SU** superseded · **BX** blocked by a genuine external dependency · **RR** residual risk with a documented
disposition.

| Family | Class | Note |
|---|---|---|
| ARC-01…05, ARC-07, NFR-01…05 | CV | |
| ARC-06 (Linux) | DF | macOS only for 1.x (owner decision 2026-12-06) |
| HOST-01…13, UI-01…21, LC-01…11, CLI-01/02, DOC-01, CI-01, PUB-01…03, DATA-01…05 | CV | UI-12/UI-14 owner-qualified |
| LC-12 (provider-side cancellation) | RR | accepted limitation |
| AI-01…12, BILL-01…09, INT-01…04 | CV (optional capability) | M11 controls on offline/synthetic evidence; Claude Code adapter DF |
| DYN-01…06, TGT-01…10, CAP-01…05, POL-01…09, APR-01…13, NET-01…05, ENV-01…05, ISO-01…03 | CV for the existing bounded scope | expansion DF (R2/R3); fuzzing, AI adversarial suites, GUI automation, native exploit validation DF |
| AIDYN-01 | DF | R5 / AC-M11-18 |
| AIDYN-02…04 | CV (optional, deterministic provider) | |
| PROF-01…04 | CV with RR | Swift/Objective-C held-out recall 26/29 (AC-M11-14, accepted limitation) |
| PROF-05 (Target B) | DF | with M12 |
| STD-01…04 | CV | R4 adds requirement-level verification |
| TOOL-01…05, DEP-01/02 | CV | RPM/unknown distributions, Windows images, registry images: unsupported (reported, never clean) |
| EVD-01…09, GATE-01…03 | CV | |
| RES-01…03 | CV | memory-pressure pausing optional (DF) |
| VAL-01…03 | CV with qualifications (M8); **RR for R7** | R7 v2: T1 (overall recall 87.8 %) and T7 (89.2 %, no false fixed) NOT MET; v1: T1, T2, T3, T6, T7 NOT MET (preserved); **accepted by the owner 2026-12-14 as documented limitations** (report §14; issues #8, #9) |

No requirement of the supported profile is left unimplemented. Its independent effectiveness validation (R7) did not
meet five of eleven registered thresholds on the first set and two of eleven on the second, after the improvement
cycle; that result is a residual risk requiring the owner's disposition, not a pass.

## 5. Milestones, acceptance criteria and issues

| Item | Class | Note |
|---|---|---|
| M0–M9, M11 acceptance records | CV (historical, unchanged) | conditional acceptances and accepted limitations preserved |
| AC-M11-14 (Swift/ObjC held-out) | RR | NOT MET, accepted 2026-12-07 |
| AC-M11-18 / R5 | DF | |
| M10 (Claude Status) | SU / suspended | not a framework requirement; evidence preserved |
| M12 (Target B) | DF | |
| 2026-12-10 readiness scope (R2, R3, R5 as required) | SU | by the 2026-12-13 revision |
| Hosted-CI approval restriction for SAFE | SU | owner relaxation recorded in AGENTS.md |
| Issue #1 cross-spawn (alerts 2, 12, 13) | CV | upgraded to 7.1.2 |
| Issue #2 Semgrep ≥ 1.188.0 (alerts 5, 9) | BX + RR | fix eligible 2026-12-16 under the release-age buffer; not reachable |
| Issue #3 minimatch (alerts 1, 3, 14) and mcp (alerts 4, 6, 7, 8, 10) | BX + RR | minimatch 11.0.10 eligible 2026-12-14 (alert 14); 3.x/10.x and mcp have no fix inside dependents' ranges; development-only or not reachable |
| Issue #4 wcmatch (alert 11) | RR | bounded availability risk; Semgrep still pins `wcmatch~=8.3` |
| Issue #5 | R1–R8 completed; readiness accepted 2026-12-14 | **closed** with the owner's decision (option A) |
| Issue #8 (clean osv-scanner results list no packages) | RR, maintenance | owner-accepted T7 shortfall; correction on development fixtures only |
| Issue #9 (R7 v2 detection gaps, path-traversal false positive) | RR, maintenance | owner-accepted T1 shortfall; rules on development fixtures only |

Dispositions with reachability, mitigations, residual risk, upstream and review triggers are in
[dependency-alert-triage.md](dependency-alert-triage.md).

## 6. Program acceptance criteria

| Criterion | Evidence |
|---|---|
| AC-S01 Revised scope documented and consistent | this document; `tools/doc_status_check.py` 0 problems |
| AC-S02 R4 implemented, tested and independently reviewed | `standards/methods.py`, method inventory 1.0.0, tests, two review passes |
| AC-S03 R6 provenance and coverage validated | tool and data hash verification, freshness, unmatched ecosystems, stale interpreters (tests) |
| AC-S04 R7 thresholds T1–T11 | `r7-effectiveness.json` of the consolidated validation (MET / NOT MET as measured) |
| AC-S05 Local consolidated validation passes on the candidate | `safe-r8-validate` run |
| AC-S06 Hosted CI and release rehearsal succeed on the candidate | workflow runs |
| AC-S07 Installation, upgrade, rollback, backup and recovery validated | install check, release dry run, backup tests |
| AC-S08 Dependency risks have defensible dispositions | triage document, issues #1–#4 |
| AC-S09 No dependency on Strix or another external assessment platform | repository search; dependency manifests |
| AC-S10 Exact candidate identified; GO/NO-GO supported by evidence | readiness report |
