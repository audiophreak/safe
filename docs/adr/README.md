# Architecture decision records

| ADR | Title | Status |
|---|---|---|
| [ADR-0001](0001-product-name-safe.md) | Product name SAFE (naming, distribution/import names) | Accepted (D1) |
| [ADR-0002](0002-python-engine-stack.md) | Python engine with uv, Typer, FastAPI, Pydantic | Accepted (M0) |
| [ADR-0003](0003-static-export-web-console.md) | Web console as a Next.js static export served by the API | Accepted (M0) |
| [ADR-0004](0004-sse-progress-streaming.md) | Server-Sent Events for progress | Accepted (M0) |
| [ADR-0005](0005-sqlite-state-store.md) | SQLite (WAL) as the single state store | Accepted (M0) |
| [ADR-0006](0006-claude-code-cli-integration.md) | Integrate Claude Code through the unmodified CLI in safe mode | Candidate; amended by ADR-0016 (D5 open until M4) |
| [ADR-0007](0007-no-pause-in-v1.md) | No pause control in v1; stop and resume from checkpoint | Accepted (M0) |
| [ADR-0008](0008-pydantic-json-schema.md) | Pydantic models as the schema source of truth | Accepted (M0) |
| [ADR-0009](0009-default-release-gate-policy.md) | Default release gate policy | Accepted (M0) |
| [ADR-0010](0010-licence-apache-2.md) | Apache License 2.0 | Accepted (D2) |
| [ADR-0011](0011-runner-process-per-assessment.md) | One supervised runner process per assessment | Accepted (M0) |
| [ADR-0012](0012-engine-mediated-dynamic-actions.md) | Engine-mediated action loop for AI-directed dynamic testing | Accepted (M0) |
| [ADR-0013](0013-m1-lifecycle-refinements.md) | Lifecycle refinements found during M1 (epochs, extra transitions, explicit simulation) | Accepted (M1) |
| [ADR-0014](0014-shared-controller-and-local-sessions.md) | Shared engine controller; sessions and launch tokens in the state database | Accepted (M1) |
| [ADR-0015](0015-snapshots-from-git-objects.md) | Target snapshots built from the Git object database | Accepted (M1) |
| [ADR-0016](0016-model-billing-and-provider-independence.md) | Fail-closed model billing authorization; provider-independent integration (D3/D5) | Accepted for M1; implemented by ADR-0022/0023 (M4) |
| [ADR-0017](0017-assessment-target-model.md) | Assessment target model, environments and multi-target correlation | Accepted as design (impl. M2–M5) |
| [ADR-0018](0018-capabilities-and-aggressiveness-policies.md) | Testing capabilities and aggressiveness policies independent of depth and authorization | Accepted as design (impl. M2–M5) |
| [ADR-0019](0019-exploit-validation-approvals.md) | Exploit-validation approval requests bound to the exact action | Accepted as design (impl. M2–M6) |
| [ADR-0020](0020-scanner-containment.md) | Contain scanner execution with a per-job macOS Seatbelt profile | Accepted for M3 |
| [ADR-0021](0021-scanner-acquisition-and-offline-intelligence.md) | Pinned scanner acquisition and offline vulnerability intelligence | Accepted for M3 |
| [ADR-0022](0022-ai-provider-integration-and-trust-boundary.md) | Provider-independent AI sessions with an engine-enforced trust boundary | Accepted for M4 (real providers disabled) |
| [ADR-0023](0023-ai-billing-budgets-and-ledger.md) | Pre-request authorization, SAFE-side budgets and a three-amount usage ledger | Accepted for M4 |
| [ADR-0024](0024-container-runtime-isolation.md) | Container runtime isolation (container_i2) for web/API targets; native VM deferred | Accepted for M5 |
| [ADR-0025](0025-dynamic-execution-policy-and-approvals.md) | Typed operations, an independent policy engine and bound per-action approvals | Accepted for M5 |
| [ADR-0026](0026-console-serving-and-csp.md) | SAFE Console served as a static export with per-page script-hash CSP | Accepted for M6 |
| [ADR-0027](0027-relay-reachability-and-https-test-trust.md) | Relay-only reachability of isolated replicas and explicit per-environment HTTPS trust | Accepted for M6 (amends ADR-0024) |
| [ADR-0028](0028-runtime-browser-and-zap-adapters.md) | Containerized browser (Playwright over CDP) and OWASP ZAP adapters for isolated replicas | Accepted for M6 |
| [ADR-0029](0029-reporting-model-and-evidence-classes.md) | One canonical report document, five renderers and explicit evidence classes | Accepted for M7 |
| [ADR-0030](0030-release-gate-and-risk-acceptance.md) | Deterministic release gate, auditable risk acceptance, owner-only governance | Accepted for M7 |
| [ADR-0031](0031-relay-local-access-control.md) | Relay local access control (R-48) | Accepted for M7 |
| [ADR-0032](0032-git-history-secret-scanning.md) | Git-history secret scanning without executing target-controlled content | Accepted for M7 |
| [ADR-0033](0033-container-and-iac-scanning.md) | Container image, OS package and infrastructure-as-code scanning (TOOL-05) | Accepted for M8 |
| [ADR-0034](0034-catalog-versioning-and-archive.md) | Versioned SAFE-authored baselines with an archive of historical descriptors | Accepted for M8 |
| [ADR-0035](0035-r48-conditional-acceptance.md) | Narrow conditional acceptance of residual risk R-48 | Accepted for M8 |
| [ADR-0036](0036-detection-evaluation-and-fail-closed-containment.md) | Held-out detection evaluation and verified (fail-closed) scanner containment | Accepted for M8 |
| [ADR-0037](0037-disposable-macos-vm-with-tart.md) | Disposable native macOS VM (I3) with Tart and a null network | Accepted for M8 |
| [ADR-0038](0038-fable-routing-and-api-credentials.md) | Fable 5.2 routing, versioned model identities and API credentials via Keychain | Accepted for M8 |
| [ADR-0039](0039-stage-a-provenance-from-session-metadata.md) | Stage A provenance from Claude Code session metadata; refusals and deviations recorded | Accepted for M8 |
| [ADR-0040](0040-evaluation-method-corrections.md) | Evaluation method corrections after Stage A round 1 (final severity, one-to-one attribution, negative control v2, prompt v2, injection set) | Accepted for M8 |
| [ADR-0041](0041-finding-categories.md) | Finding categories separate confirmed vulnerabilities from confirmed control observations | Accepted for M8 |
| [ADR-0042](0042-v1-automated-inference-scope.md) | SAFE v1.0 automated inference scope (official API only, manual workflow retained, Stage B deferred); AC-M4-01 scope decision | Accepted for M8 |
| [ADR-0043](0043-runtime-assessment-methodology.md) | Runtime methodology: declaration-assisted primary, autonomous reported separately, declaration-sized P5 authorization | Accepted for M8 |
| [ADR-0044](0044-included-api-credits.md) | Consuming subscription-included API credits without additional expenditure (billing class, verification, bounded authorization) | Accepted for M8 |
| [ADR-0045](0045-provider-wire-schemas.md) | Provider wire schemas for structured output (canonical validation kept) and bounded pilot recovery | Accepted for M8 |
| [ADR-0046](0046-standards-grounded-mapping.md) | Standards-grounded requirement mapping (pinned-catalog retrieval, cited selection, deterministic validation) and a cumulative included-credit ceiling | Accepted for M8 |
| [ADR-0047](0047-contextual-severity-rubric.md) | Contextual severity rubric for AI findings: challenge answers CVSS v4.0 base metrics; SAFE builds and scores the vector; proposed, rubric and final severity kept apart | Accepted for M8 |

Template: copy any ADR; sections Context, Decision, Consequences; status Proposed → Accepted → Superseded.
