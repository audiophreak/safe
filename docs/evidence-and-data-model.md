# Evidence and data model

Status: M0 design, amended 2026-12-01 for multi-target assessments, testing policies and
exploit-validation approvals (logical model in [targets-and-testing-policies.md](targets-and-testing-policies.md)
§6; schemas implemented in M2 in `safe_framework.schemas`). Pydantic models are the source of truth from M1; JSON Schemas (2020-12) are
generated into `schemas/` (`safe schemas export`) and versioned. M1 implements the operational subset listed in
[m1-implementation.md](m1-implementation.md) §3.

## 1. Entities

```mermaid
erDiagram
    TARGET ||--o{ ASSESSMENT : "assessed in"
    ASSESSMENT ||--|| MANIFEST : records
    ASSESSMENT ||--o{ PHASE_EXECUTION : runs
    PHASE_EXECUTION ||--o{ WORK_UNIT : contains
    WORK_UNIT ||--o{ WORKER : "executed by"
    WORKER ||--o{ OWNED_PROCESS : owns
    ASSESSMENT ||--o{ EVENT : emits
    WORK_UNIT ||--o{ EVIDENCE : produces
    ASSESSMENT ||--o{ FINDING : contains
    FINDING }o--o{ EVIDENCE : "supported by"
    FINDING ||--o{ FINDING_HISTORY : "changes"
    FINDING ||--o{ RISK_ACCEPTANCE : "may have"
    ASSESSMENT ||--o{ REQUIREMENT_RESULT : "coverage"
    REQUIREMENT_RESULT }o--|| CATALOG_REQUIREMENT : "of"
    ASSESSMENT ||--o{ APPROVAL : requests
    ASSESSMENT ||--o{ ASSESSMENT_TARGET : "includes (role)"
    ASSESSMENT_TARGET }o--|| TARGET_IDENTITY : "refers to"
    TARGET_IDENTITY ||--o{ RUNTIME_ENVIRONMENT : "runs in"
    RUNTIME_ENVIRONMENT ||--o{ ENVIRONMENT_DIFFERENCE : "differs by"
    FINDING ||--o{ APPROVAL : "validation proposed"
    APPROVAL ||--o{ APPROVAL_DECISION : "decided by"
    APPROVAL ||--o| VALIDATION_EXECUTION : executes
    FINDING ||--o{ CORRELATION : "cross-target evidence"
    ASSESSMENT ||--o{ MODEL_SESSION : uses
    ASSESSMENT ||--|| GATE_DECISION : "results in"
```

## 2. Finding schema (normalized)

| Field | Type | Notes |
|---|---|---|
| `finding_id` | string | Stable: `SAFE-` + base32(sha256(target_id, rule/category, normalized location, root-cause key))[:16]; stable across assessments of the same target for dedupe and history |
| `assessment_id` | ULID | |
| `target` | {id, commit, snapshot_sha256} | Primary target; see `target_identity_ids` for multi-target findings |
| `target_identity_ids[]` | refs | Every target identity whose evidence supports the finding (TGT-08) |
| `validation_state` | enum (§3a) | Engine-assigned; independent of `verification_status` (EVD-08) |
| `production_applicability` | applies_as_tested / likely_applies / uncertain / not_applicable_to_production | Runtime findings only (EVD-09) |
| `environment_difference_ids[]` | refs | Differences that determined the applicability rating |
| `component` | string | From architecture discovery |
| `locations[]` | {path (snapshot-relative), start_line, end_line, snippet_hash} | Paths validated to exist in snapshot |
| `title`, `description` | text | Plain text/Markdown (sanitized) |
| `cwe[]`, `cve[]`, `requirements[]` | IDs with catalog version (e.g. `ASVS v5.0.0-1.2.5`) | |
| `severity` | CRITICAL/HIGH/MEDIUM/LOW/INFO | Derived from CVSS where scored, else policy table |
| `confidence` | HIGH/MEDIUM/LOW + rationale | |
| `cvss` | {version: "4.0", vector, base_score, threat/environmental optional} | Vector authored (by rules or reviewer), score computed deterministically |
| `verification_status` | enum (§3) | Engine-assigned |
| `root_cause`, `attack_prerequisites`, `trust_boundaries[]` | text / refs | |
| `impact` | {confidentiality, integrity, availability} | NONE/LOW/HIGH |
| `compensating_controls[]` | text + evidence refs | |
| `evidence_ids[]` | refs | ≥1 required for any status above UNTESTED_HYPOTHESIS |
| `sources[]` | {kind: scanner/ai/dynamic/manual, id, version, rule_id} | |
| `remediation`, `regression_tests[]` | text / test specs | |
| `residual_risk` | text | |
| `risk_acceptance` | ref | |
| `history[]` | status transitions, remediation and validation events | |

## 3. Verification status taxonomy

| Status | Rule for assignment |
|---|---|
| `CONFIRMED_RUNTIME` | Dynamic evidence meeting the rules in dynamic-testing-architecture §4 |
| `CONFIRMED_SOURCE` | Definitive source analysis: deterministic rule with precise match + reviewer/AI agreement + reachability evidence (e.g. call path) recorded |
| `SUSPECTED` | Plausible issue with partial evidence |
| `SCANNER_OBSERVATION` | Unverified scanner output |
| `UNTESTED_HYPOTHESIS` | Model/threat-model hypothesis without evidence |
| `CONTROL_DEFICIENCY` | Missing/weak security control (e.g. no rate limiting) with evidence of absence in scope |
| `NOT_APPLICABLE` | Justified exclusion |
| `NOT_TESTED` | In scope, not verified |

Additional lifecycle statuses: `FIXED_PENDING_VERIFICATION`, `FIXED_VERIFIED`, `RISK_ACCEPTED`,
`FALSE_POSITIVE` (with justification and reviewer).

## 3a. Validation state (exploit-validation workflow)

`NOT_REQUESTED → AWAITING_APPROVAL → APPROVED → VALIDATING → VALIDATED | REFUTED | INCONCLUSIVE`,
plus `DECLINED_REPORT_ONLY`, `DENIED`, `EXPIRED`, `SUPERSEDED`, `CANCELLED`. Reports group findings
as **source-confirmed** (`CONFIRMED_SOURCE`), **runtime-confirmed** (`CONFIRMED_RUNTIME`),
**suspected** (`SUSPECTED`, `SCANNER_OBSERVATION`) and **awaiting validation** (validation state
`AWAITING_APPROVAL`/`APPROVED`/`VALIDATING`). `VALIDATED` moves a finding to `CONFIRMED_RUNTIME` only
when the dynamic evidence rules are met; declining or denying validation never removes evidence or
downgrades the verification status (APR-08).

## 4. Evidence

- Stored content-addressed: `~/SecurityAssessments/<id>/evidence/sha256/<aa>/<hash>` (0400) with
  a metadata record: kind (scanner-raw, normalized, http-exchange, screenshot, log, process-state,
  model-transcript-excerpt, diff), producer (adapter + version), work unit, timestamps, size,
  sensitivity class, redaction applied, parent evidence (derivations).
- **Hash chain:** each evidence record includes the SHA-256 of its content; the assessment
  manifest includes a Merkle root over all evidence hashes at completion. `safe verify
  --evidence ID` recomputes and checks.
- **Redaction:** secrets detected by Gitleaks rules + entropy heuristics are replaced in derived
  views; raw evidence that contains secrets is classified `SECRET-BEARING` and never exported,
  sent to a model or rendered without explicit owner action.
- **Sensitivity classes:** `PUBLIC-SAFE` (synthetic), `INTERNAL` (default), `CONFIDENTIAL`
  (source code, findings), `SECRET-BEARING`.
- **Deduplication:** by `finding_id`; scanner duplicates merged with all sources retained.
- **Traceability:** every report statement about a finding links to `finding_id` → `evidence_ids`
  → producing work unit → tool/model versions in the manifest.

## 5. Assessment manifest

```yaml
safe_version: 1.0.0
assessment_id: 01J...            # ULID
target: {id, display_name, commit, ref, snapshot_sha256, working_tree_included: false}   # primary
targets: [{identity_id, kind, role, immutable_identity, environment_class, isolation_level}]
environments: [{id, class, config_fingerprint, data: synthetic|masked|production,
                integrations: {name: live|mocked|disabled}, differences: [...]}]
testing: {depth, capabilities_selected[], effective_plan[], policy, effective_ceiling,
          ceiling_source: environment|manifest|production_v1_limit}
approvals: [{approval_id, finding_id, procedure_sha256, decision, decided_at, channel}]
configuration: {depth, profiles[], baseline, phases[], limits, config_sha256}
standards: [{catalog: owasp-asvs, version: 5.0.0, status: final, sha256}]
tools: [{id: gitleaks, version, path_sha256, exit_codes_seen}]
models: [{phase, provider, cli_version, requested_model, requested_effort,
          effective_models_reported[], verification: verified|unverified|not_observable}]
authorization: {manifest_sha256, approved_at, approved_via, dynamic_testing: true|false}
timestamps: {created, started, finished}  # UTC, plus monotonic durations
environment: {os, arch, cpu_class, memory_class}   # no hostnames, usernames or serials
limitations: [...]
evidence_merkle_root: sha256
```

## 6. ASVS coverage record

`{requirement_id, catalog_version, level, applicability(justification), state(PASS|FAIL|
PARTIALLY_VERIFIED|NOT_TESTED|NOT_APPLICABLE), method(scanner|ai-review|dynamic|manual),
evidence_ids[], finding_ids[], notes}`. `PASS` requires positive evidence (e.g. a passing test,
a verified configuration); absence of findings yields `NOT_TESTED`.

## 7. Storage protection

- Directories created with `os.makedirs(mode=0o700)` + post-check; files via
  `os.open(O_CREAT|O_EXCL|O_NOFOLLOW, 0o600)`; writes to temp + `os.replace`.
- Path containment: `resolve(strict=True)` + `is_relative_to(root)` + per-component `lstat` symlink
  checks for any path derived from external input.
- Retention: per-class retention days (default: evidence 180 d, reports kept, AI views deleted at
  completion); deletion moves to `~/.Trash` (macOS) or a quarantine dir, then purges on schedule.
- Backup/restore: `safe backup --to DIR` creates a tar.zst with manifest + hashes (SQLite online
  backup API); `safe restore` verifies hashes before import.
- Sanitized export: path placeholders, removal of usernames/hostnames, secret-bearing evidence
  excluded, preview before export.
- Credentials (API keys if configured): macOS Keychain (`security` framework via `keyring`), never
  SQLite, config files or browser.
