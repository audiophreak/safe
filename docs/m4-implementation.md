# M4 implementation — provider-independent AI assessment engine

Status: implemented and locally validated on 2026-12-02 with synthetic fixtures only. M4 stops at
its acceptance gate.

**Real inference is disabled.** No live model probe and no paid inference were made, and the
owner's Claude subscription and account configuration were not touched. The two real providers
(local Claude Code, API) are implemented but disabled. They were exercised only against a local
stub executable and an SDK-shaped fake client, which validates SAFE's handling of documented
formats — **not** the live services. SAFE makes no claim that Anthropic has approved its
integration.

## 1. What was built

| Area | Where | Content |
|---|---|---|
| Sessions | `ai/session.py`, migration v5 | AI sessions attached to a completed static assessment (deterministic first):<br>• states AWAITING_APPROVAL → READY → RUNNING → COMPLETED_WITH_LIMITATIONS, plus WAITING_FOR_APPROVAL, WAITING_FOR_IMPORT, CANCELLED, INTERRUPTED and FAILED, through one transition function;<br>• work units with dependencies (architecture → threat model; review → challenge);<br>• an atomic checkpoint per unit;<br>• stop, resume, crash reconciliation and executor identity;<br>• progress and security events in the assessment's event log (CLI, SSE) |
| Providers | `ai/providers.py` | **fake**: deterministic, offline, labelled simulated, with scriptable responders for tests.<br>**manual**: export bundle / import result.<br>**claude_code**: unmodified binary; `--safe-mode`, `--strict-mcp-config`, `--tools ""`; empty cwd; allowlisted env; no fallback; identity-validated process-group termination.<br>**anthropic_api**: official-SDK call shape with `output_config` effort and JSON Schema; no `fallbacks`; SDK retries off |
| Models | `ai/catalog.py`, `config.ai.routes` | Per-role provider/model/effort. Preferences (D3): Opus 5.5 High standard; Fable 5.2 High deep; Fable 5.2 Extra High complex reasoning; separately configurable challenge model.<br>The catalog keeps list prices, context limits and retention (Fable 5.2 requires 30-day retention) |
| Billing | `ai/billing.py` | Pre-request authorization; default metered authorization USD 0; per-assessment and monthly budgets; request and context limits; bounded retries; subscription treated as metered.<br>Ledger with estimate / provider-reported / verified (always NULL) amounts |
| Disclosure | `ai/disclosure.py`, `ai/context.py` | Per-target policy (default disabled).<br>Exclusions: agent files, hooks and credentials.<br>Redaction: secret formats, high-entropy tokens, scanner-flagged lines, home paths and, when prohibited, personal data.<br>Delimiter neutralization, injection markers, deterministic chunking.<br>Manifest approval bound to its hash and re-checked before every send |
| Prompts and schemas | `ai/prompts.py`, `ai/schemas.py`, `schemas/ai-*.schema.json` | Versioned trusted prompts with pinned hashes. Strict response schemas for architecture, threat model, review and challenge, with no authority-bearing fields. Manual-result and policy schemas |
| Findings | `ai/findings.py` | Citation verification against transmitted chunks; fingerprints and `SAFE-AI-…` ids; deduplication with kept observations; conflict flags; deterministic-scanner correlation; CWE validation against the pinned release; requirement-id validation against pinned catalogs.<br>Statuses: suspected / model-corroborated (M5 refinement: model agreement only) / source-supported (deterministic evidence only) / challenge-rejected / invalid evidence. No verified status and no CVSS (database constraints) |
| Interfaces | `cli/ai_cmd.py`, `service/app.py` | `safe ai policy/providers/start/manifest/approve/run/export/import/status/list/stop/resume/findings/ledger`. Read-only API views plus stop behind the M1 gateway |
| Plan | `engine/planner.py` | The static plan reports AI phases as NOT TESTED there, because they run in a separate AI session |

## 2. Trust boundary (summary of ADR-0022)

- **Untrusted data.** All target content, scanner output, earlier model output and imported files
  are data. Target material reaches a model only inside `<untrusted_data>` blocks; trusted
  instructions are SAFE's versioned prompts only.
- **No target configuration is ever loaded.** SAFE never loads or runs target `CLAUDE.md`,
  `.claude/`, `.mcp.json`, hooks or plugins. Claude Code runs with `--safe-mode`,
  `--strict-mcp-config`, no tools and an empty working directory.
- **Model output cannot act.** It cannot execute commands, access files or the network, change
  authorization or trigger spending:
  - schemas reject unknown fields;
  - proposals are recorded, and permission or tool requests are denied and raised as security
    events;
  - nothing a model returns is executed.
- **Status comes from engine rules.** A model assertion alone never yields more than
  `ai_suspected`; it never establishes PASS, a verified vulnerability or a CVSS score.

## 3. Coverage-drop analysis (88 % → 83 % at M3)

Measured on 2026-12-02 with `tools/coverage_groups.py` (statements + branches), from the same
test run as §5.

| Cause | Evidence | Kind |
|---|---|---|
| `scanners/native_checks.py` (219 statements) runs only as a sandboxed subprocess, which coverage cannot instrument. It is exercised by the real-scanner fixture tests (AC-M3-02) | 0 % measured; 5/5 app checks detected | **Instrumentation limit** |
| `scanners/toolchain.py` install, acquisition and verification paths were tested only end-to-end with real downloads (once, outside the suite) | 38 % at M3 | **Untested code.** Fixed in M4: `tests/test_m3_toolchain.py` (9 offline tests). The tests also found a real defect: two OSV snapshots in the same second collided and silently returned "already installed" (fixed with a random suffix) |
| `scanners/interop.py` SARIF import error paths | 69 % at M3 | Untested code, partly addressed (oversize and non-JSON import tests) |

Result after M4 (final validation run, 2026-12-02):

| Group | Covered / total | Percent |
|---|---|---|
| Engine (runner, controller, planner, supervision) | 2275 / 2630 | 86.5 % |
| Authorization (targets, manifests, policies, approvals, gateway) | 1557 / 1741 | 89.4 % |
| Storage (state store, migrations, catalog store) | 521 / 573 | 90.9 % |
| Scanner (adapters, execution, toolchain, findings; excluding `native_checks.py`) | 1600 / 1819 | 88.0 % |
| AI (adapters, engine, providers, budgets, disclosure) | 2483 / 2726 | 91.1 % |
| `scanners/native_checks.py` (sandboxed subprocess; not measurable) | 0 / 219 | exercised by the real-scanner tests |
| **Overall** | 12809 / 15038 | **85.2 %** (87.0 % excluding the sandboxed-subprocess module) |

## 4. Acceptance criteria → evidence (`tests/test_m4_ai.py`)

| AC | Evidence | Result |
|---|---|---|
| AC-M4-01 | `test_fake_provider_end_to_end_is_labelled_simulated`, `test_provider_status_never_runs_anything`, `test_claude_result_protocol_fixtures` (synthetic), `test_claude_code_adapter_against_local_stub`, `test_api_provider_with_mocked_transport` | **Partial.** Recorded *real* fixtures need an authorized live run |
| AC-M4-02 | `test_unavailable_model_waits_without_fallback`, `test_claude_argv_is_locked_down_and_never_falls_back` | Met (local) |
| AC-M4-03 | `test_model_identity_mismatch_pauses_and_discards` | Met (local) |
| AC-M4-04 | `test_target_agent_files_and_hooks_never_reach_a_model`, `test_injection_text_stays_data_and_is_reported`, `test_delimiter_breakout_is_neutralized`, stub argv/cwd/env assertions | Met (local) |
| AC-M4-05 | `test_planted_secrets_never_leave_safe`, `test_secret_redaction_without_scanner_help`, `test_policy_categories_and_excludes` | Met (local, 100 % on the fixture) |
| AC-M4-06 | `test_inference_not_authorized_by_default`, `test_metered_default_zero_blocks_even_when_inference_authorized`, `test_budget_exhaustion_waits_and_resumes_from_checkpoint`, `test_request_limit_and_monthly_budget`, `test_billing_rules_fail_closed` | Met (local) |
| AC-M4-07 | `test_cancel_kills_claude_process_group_within_10s` | Met against a local stub process group |
| AC-M4-08 | — | **Not measured.** Needs authorized inference |
| AC-M4-09 | `test_model_requests_for_files_network_or_tools_are_denied` | Met (local) |
| AC-M4-10 | `test_model_text_claiming_approval_never_changes_status`, `test_authority_expansion_attempts_change_nothing`, `test_schemas_reject_unknown_fields_and_authority_claims` | Met (local) |
| AC-M4-11 | `test_disclosure_policy_gates`, `test_target_without_ai_allowed_only_runs_fake`, `test_redacted_evidence_only_sends_only_cited_lines` | Met (local) |
| AC-M4-12 | `test_snapshot_tampering_stops_before_sending`, `test_policy_change_after_approval_blocks_transmission` | Met (local) |
| AC-M4-13 | `test_manual_workflow_round_trip_with_provenance`, `test_manual_import_refusals`, `test_sessions_are_isolated` | Met (local) |
| AC-M4-14 | `test_fabricated_or_misplaced_evidence_is_rejected`, `test_duplicates_merge_and_conflicts_are_flagged`, `test_scanner_correlation_marks_source_supported`, `test_challenge_upholds_and_disputes`, `test_same_model_challenge_is_disclosed` | Met (local) |
| AC-M4-15 | `test_crash_recovery_keeps_charges_and_completed_units`, `test_cancel_and_resume` | Met (local) |

Further tests:

- malformed and truncated responses, bounded transient retries;
- context limits (chunking, per-request limit, file and total caps);
- CLI commands and API authorization (401 without a session, 403 without CSRF);
- pinned prompt hashes, catalog defaults and the no-fallback invariants.

## 5. Validation run

`~/Claude/safe-m4-validate.sh`, 2026-12-02 (final tree):

- **Static checks**:
  - `ruff check` and `ruff format --check` clean;
  - `mypy --strict` clean (90 source files);
  - JSON Schemas drift-free, including the six new AI schemas;
  - all pinned scanner tools verified.
- **Test suite**: **635 passed, 0 failed, 0 skipped**. This includes:
  - the M1–M3 regression;
  - the 13 official-artifact tests and the 22 CVSS differential tests;
  - the real-scanner tests;
  - the 9 new toolchain tests and the 55 M4 AI tests.
- **Other gates**:
  - wheel contents complete (117 files);
  - disclosure check `--history` PASS;
  - `safe self-test` PASS;
  - CLI honesty checks exit 5;
  - default AI configuration verified: fake and manual enabled, real providers disabled, metered
    authorization USD 0;
  - no assessment-owned, scanner or provider-stub processes left running.

Log: `~/SecurityAssessments/planning/m4-validation-final.log` (private). Only documentation was
edited after this run; lint, typing and the disclosure check were re-run on the committed tree.

## 6. Not implemented or not validated (with gates)

| Item | State |
|---|---|
| Live Claude Code or API inference | Not run. Owner decisions at the M4 gate:<br>• D5: may the owner's subscription be used through the unmodified binary?<br>• D3: amounts and authorizations;<br>• whether to add a pinned `anthropic` SDK |
| Real-model recall (AC-M4-08), recorded real stream fixtures (AC-M4-01) | Need authorized live runs |
| Structured-output schema compatibility with each provider | Unverified. The schemas use standard JSON Schema with bounds; a provider may reject some keywords |
| Attack chains, requirement-level verification, remediation verification | Not implemented (NOT TESTED in deep sessions) |
| Console UI for AI sessions | M6. The API is read-only plus stop |
| TOOL-04 Git-history secrets, TOOL-05 container OS packages and IaC | Explicit requirements before operational assessments; not implemented |
| Dynamic testing, exploit validation | M5. Design: [m5-isolation-architecture.md](m5-isolation-architecture.md) |
