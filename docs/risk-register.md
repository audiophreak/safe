# Risk register

Status: created 2026-12-01 (targets and testing-policy amendment); review at every milestone gate.
Threat-level detail lives in [threat-model.md](threat-model.md); this register tracks product,
safety and delivery risks with owners and treatment. Ratings: likelihood (L) and impact (I) on a
1–3 scale; rating = L × I (1–2 low, 3–4 medium, 6–9 high). Status: **open** (treatment designed,
not yet implemented), **mitigated** (treatment implemented and tested), **accepted** (owner-accepted
residual risk).

| ID | Risk | Cat. | L | I | Rating | Treatment | Threats / reqs | Milestone | Status |
|---|---|---|---|---|---|---|---|---|---|
| R-01 | Active discovery (P3) or exploit validation damages a shared environment (crash, corrupted data, lockouts) | Safety | 2 | 3 | 6 high | P3 risk statement; staging ceiling P4; P5 only on disposable digest-pinned environments; rate limits; abort on error bursts; cleanup inventory | T30, POL-02/04/07 | M5 | open |
| R-02 | Production impact or data exposure through testing | Safety | 1 | 3 | 3 medium | Separate production authorization; v1 code-constant limit P1/P2; no real credentials; safe methods only | T31, POL-05/06/07 | M5 | open |
| R-03 | AI model expands its own permissions or steers the engine outside scope | Security | 2 | 3 | 6 high | Engine-only enforcement; no permission channel for the model; escalation attempts denied/logged/phase stopped; M8 prompt-injection and escalation suites | T26, AIDYN-02/03 | M4/M5/M8 | open |
| R-04 | Approval bypass: forged, replayed or stale approvals; action changed after approval | Security | 2 | 3 | 6 high | Authenticated owner channels only; binding hash recomputed before execution; single use; expiry; audit trail | T27–T29, APR-04…07 | M5/M8 | open |
| R-05 | Approval fatigue leads to uninformed approvals | Human | 2 | 2 | 4 medium | Effects/side effects first; typed confirmation for P4; no batch approval in v1; per-request expiry | T35, UI-17 | M6 | open |
| R-06 | Findings from replica/staging over- or under-state production risk | Assurance | 2 | 2 | 4 medium | Environment differences, production applicability rating, correlation basis in reports | T33, TGT-04, EVD-09 | M5/M7 | open |
| R-07 | Replica receives production data, live credentials or reaches live integrations | Privacy | 1 | 3 | 3 medium | Replica policy (synthetic data, disposable credentials, mocks, internal network, egress allowlist); data classification recorded | T32, TGT-05 | M5 | open |
| R-08 | Native macOS testing in the owner's session is mistaken for isolation | Safety | 2 | 3 | 6 high | Isolation levels I0–I3 with ceilings; exploit validation only in disposable VMs; wording rules in reports | T34, TGT-06 | M5 | open |
| R-09 | Wrong target tested because a mutable reference changed (tag, image tag, DNS) | Assurance | 2 | 2 | 4 medium | Immutable identities; re-verification before runtime actions | T36, TGT-02/07 | M3/M5 | open |
| R-10 | Simulated or skipped work presented as security assurance | Assurance | 1 | 3 | 3 medium | Mandatory `--simulate`, `NOT_ASSESSED`, NOT TESTED reasons, honesty rules in CLAUDE.md | AC-M1-14, CAP-03 | M1 | mitigated |
| R-11 | SAFE signals or kills unrelated owner processes | Safety | 1 | 3 | 3 medium | Identity-validated signalling only; AST policy test | T6, LC-06 | M1 | mitigated |
| R-12 | Unauthorized paid model usage | Financial | 1 | 2 | 2 low | Fail-closed billing policy; no provider in M1; D3 at M4 | BILL-01…08 | M1/M4 | mitigated for M1; open for M4 |
| R-13 | Claude subscription integration not permitted by provider terms | Legal/policy | 2 | 2 | 4 medium | Provider-independent design; decision at M4 gate (D5); API-provider alternative | INT-01…04 | M4 | open |
| R-14 | Same-user malware abuses SAFE's local service or state | Security | 1 | 3 | 3 medium | Documented trust boundary; out of scope for v1 | T22 | — | accepted (design) |
| R-15 | Disk exhaustion on the development Mac during long assessments or replicas | Operational | 2 | 2 | 4 medium | Preflight, reserve pause, quotas; container/VM disk limits in M5 | T20, NFR-05 | M1/M5 | partially mitigated |
| R-16 | Scanner/AI false negatives give false assurance | Assurance | 2 | 3 | 6 high | Coverage states, NOT TESTED, fixture metrics and thresholds, gate INSUFFICIENT EVIDENCE | VAL-02, EVD-05/06 | M3–M8 | open |
| R-17 | Public repository leaks private data | Privacy | 1 | 3 | 3 medium | Disclosure checker (tree, history, commit metadata, artifacts), gitleaks, CI scan | PUB-02, AC-M1-13 | M1/M9 | mitigated (local) |
| R-18 | Linux behaviour unverified until hosted CI runs | Delivery | 2 | 1 | 2 low | CI workflow defined; run on milestone tag after push authorization | ARC-06, AC-M1-10 | M1/M2 | open |
| R-19 | Scope growth from the targets/policy amendment delays milestones | Delivery | 2 | 2 | 4 medium | Allocation fixed per milestone (schemas M2, operations M3–M7, validation M8); no premature implementation | — | M2–M8 | open |
| R-20 | Disposable macOS VMs unavailable or constrained (licence terms, host resources) | Operational | 2 | 2 | 4 medium | I3 optional; without it native exploit validation is NOT TESTED; evaluate in M5 | TGT-06 | M5 | open |
| R-21 | Out-of-scope request through redirects, DNS rebinding or changed resolution | Security | 2 | 3 | 6 high | Egress proxy; per-hop re-evaluation; DNS pinning; forbidden address classes | T37, NET-01…05 | M5/M8 | open |
| R-22 | Contaminated or leftover disposable environments (state, resources, credentials) | Operational | 2 | 2 | 4 medium | Inventory-before-create, baseline snapshots, verified reset/cleanup, startup recovery | T38, ENV-01…05 | M5/M8 | open |
| R-23 | Over-isolation makes low-risk macOS checks impractical (VM required for inspection) | Delivery | 2 | 1 | 2 low | R0 inspection never requires a VM (ISO-02) | ISO-02 | M2/M5 | open |
| R-24 | Mutable upstream references (branches, "latest" URLs, release assets) change catalog content silently | Supply chain | 3 | 3 | 9 high | Descriptors bind to commit ids or version-specific URLs; SHA-256 pinned; mismatch refused and logged; Git blob ids compared with the host's listing at acquisition; mutable-URL limitation recorded per descriptor; test forbids `main`/`master`/`latest` URLs | STD-01, STD-03 | M2 | mitigated (found: ASVS `v5.0.0` is a branch) |
| R-25 | Official reference material contains errors, leading to a wrong validation verdict | Quality | 2 | 2 | 4 medium | Discrepancies are investigated and proven from the publisher's own data (FIRST lookup table); the documented list is exact, so any new mismatch fails the test | STD-04 (CVSS) | M2 | mitigated |
| R-26 | SAFE-authored baselines are inaccurate or mistaken for official standards | Quality | 2 | 3 | 6 high | `safe-authored` authority on every catalog, row and export; `safe-` id prefix reserved; CWE references validated against the official CWE release; owner content review at AC-M3-11 | STD-04 | M2/M3 | open (review pending) |
| R-27 | Upstream format changes (e.g. CWE 5.0 "Groupings") break or silently degrade imports | Operational | 2 | 2 | 4 medium | Strict parsers fail instead of guessing; independent completeness counts per release; descriptors re-reviewed per version | STD-01 | M2+ | mitigated |
| R-28 | Ambiguous official identifiers (WSTG 4.2 `WSTG-INPV-13`) cause wrong mappings | Quality | 2 | 2 | 4 medium | Such ids are tagged `ambiguous-id` with every official name; mappings to them are refused | STD-02 | M2 | mitigated |
| R-29 | Spreadsheet formula injection through coverage CSV exports | Security | 2 | 2 | 4 medium | Every cell neutralized (apostrophe prefix for formula-leading characters incl. full-width forms); all cells quoted | EVD-06 | M2 | mitigated |
| R-30 | Apple removes or changes `sandbox-exec` / Seatbelt | Platform | 2 | 3 | 6 high | Scanners fail closed (`containment_unavailable`); containment tests run in every validation | ADR-0020 | M3+ | open |
| R-31 | A scanner or its dependencies are compromised upstream | Supply chain | 2 | 3 | 6 high | Exact versions, release-age buffer, publisher SHA-256, hash-locked Python environments; sandbox denies network, exec and writes outside the job; no Homebrew copies | ADR-0021 | M3+ | mitigated (signatures not verified) |
| R-32 | Stale offline vulnerability data hides new advisories | Quality | 3 | 2 | 6 high | Snapshot date and hash recorded per scan; refresh is an explicit owner command; reports state the snapshot | ADR-0021 | M3/M7 | open |
| R-33 | False negatives presented as assurance | Quality | 2 | 3 | 6 high | Clean scans never yield PASS for partial checks; ground truth measured on fixtures only; NOT_ASSESSED verdict | TOOL-02, EVD-06 | M3+ | mitigated |
| R-34 | Target-controlled scanner configuration or suppressions hide findings | Security | 3 | 3 | 9 high | Explicit SAFE configs, `--disable-nosem`, `--ignore-gitleaks-allow`, `--ignore-nosec`, `--norc`, hard-linked view without `.gitleaksignore`; fixture proves each | ADR-0020 | M3 | mitigated |
| R-35 | A sandboxed tool escapes supervision (detached process) | Security | 1 | 3 | 3 low | Job token sweep, process-group kill, descendant scanning; documented residual (environment cleared + detached) | ADR-0020 | M3 | open |
| R-36 | Target content steers a model (prompt injection) toward false negatives or unsafe proposals | Security | 3 | 2 | 6 high | Target material only inside delimited data blocks; delimiter neutralization; agent files excluded; injection markers recorded; models have no tools; proposals recorded/denied; findings decided by engine rules and challenge | ADR-0022, AI-08/12 | M4 | mitigated (detection of subtle injection not measured) |
| R-37 | Confidential source or secrets disclosed to a provider | Privacy | 2 | 3 | 6 high | Disabled by default per target; exclusions; redaction incl. every scanner-flagged secret line; manifest approval bound to hash; manual bundles private and recorded; ZDR targets fake-only | ADR-0022, AI-09/10 | M4 | mitigated (redaction is pattern-based; unknown secret formats may pass) |
| R-38 | Unexpected spend through subscription usage credits or API billing | Financial | 2 | 2 | 4 medium | Default USD 0; subscription treated as metered; upper-bound pre-authorization; ledger; unknown outcomes charged; no fallback | ADR-0023, BILL-01…09 | M4 | mitigated (SAFE-side estimates only; no provider-enforced cap) |
| R-39 | Model claims treated as verified vulnerabilities or as assurance | Assurance | 2 | 3 | 6 high | Status by engine rules; citations verified; no verified status or CVSS from AI; NOT_ASSESSED verdict; reports say "suspected" | AI-12, EVD-06/07 | M4/M7 | mitigated |
| R-40 | Silent model substitution (provider fallback, alias drift) | Assurance | 2 | 2 | 4 medium | Effective-model check per response; `--fallback-model`/server fallbacks never used; manual imports with a different declared model refused | BILL-05/06, AI-07 | M4 | mitigated (manual workflow relies on the operator's declaration) |
| R-41 | Using a subscription-backed Claude Code adapter conflicts with provider terms | Compliance | 2 | 2 | 4 medium | Adapter disabled; unmodified binary under the owner's own login only; no credential handling; no approval claimed; owner decides at the M4 gate (D5) | INT-01…03 | M4 gate | open (owner decision) |
| R-42 | Provider-side data retention exceeds the target's requirement | Privacy | 2 | 2 | 4 medium | Retention requirement per target; Fable 5.2 never for ZDR; no ZDR promise for any real provider | AI-09 | M4 | mitigated |

## Review log

| Date | Change |
|---|---|
| 2026-12-01 | Register created with R-01…R-20 for the targets/testing-policy amendment and existing M0/M1 risks |
| 2026-12-02 | R-36…R-42 added for the M4 AI engine (injection, disclosure, spend, over-trust, substitution, provider terms, retention); R-03 treatment partly implemented (proposals denied and logged in M4)
| 2026-12-02 | R-21…R-23 added (network destinations, environment lifecycle, isolation proportionality) with the owner's additional requirements |
