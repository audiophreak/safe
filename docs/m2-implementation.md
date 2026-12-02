# M2 implementation — security standards engine and amendment schemas

Status: implemented and locally validated on 2026-12-02. The official catalog artifacts have **not** been
imported yet, because downloading them needs the owner's approval. Until they are imported, AC-M2-01
and AC-M2-03 are open (see §5).

M2 delivers data contracts and deterministic logic only. It adds no scanner, model provider, runtime
testing, network probing, exploit execution or console feature. Every assessment phase is still
simulated, and the security verdict is still `NOT_ASSESSED`.

## 1. What was built

| Area | Module | Content |
|---|---|---|
| Amendment schemas | `safe_framework.schemas` | Pydantic v2 models (closed and immutable) for target identities of all eight kinds; assessment targets with roles; runtime environments; the disposable-environment lifecycle and cleanup inventory; environment differences; the replica–production comparison; correlations; testing configuration and the effective plan; operation risk classes; the destination policy; authorization manifest v2 (environments, production authorization, P5 rules, approval defaults, destinations); approval requests, decisions and execution uses; the validation state; and finding targeting fields |
| v1 code constants | `schemas.policy` | `PRODUCTION_MAX_POLICY = P2`, `STAGING_MAX_POLICY = P4`, the macOS ceilings by isolation level, and the minimum isolation per risk class (R0 never needs a VM; native R3 needs I3) |
| Pure decision functions | `schemas.policy`, `schemas.network`, `schemas.approvals`, `schemas.targets` | `compute_effective_plan`, `environment_ceiling`, `isolation_sufficient`, `check_destination` / `check_redirect`, `evaluate_execution_start` / `may_continue_execution`, `validation_transition_allowed`, `ReplicaProductionComparison.applicability`. M5 enforcement will call these. In M2 they are tested only in isolation |
| JSON Schemas | `schemas/*.schema.json` (generated) | Draft 2020-12, generated from the models by `safe schemas export`. A test fails when the committed files drift from the models |
| Catalog descriptors | `standards/descriptors/*.yaml` | Committed, reviewed descriptions of official artifacts: URL, version, status, licence, attribution, redistribution terms and parser. Supports multi-file artifacts (components). The `expected_sha256` field stays `null` until the official artifact has been verified |
| Verified import | `standards.store`, `standards.parsers`, `standards.fetch` | The import pipeline: SHA-256 check (refuse and log on mismatch) → strict parser → item-count check → immutable store under `<state>/standards/<id>/<version>/` (0600 files, fsynced before the database row). HTTPS fetch is limited to an allowlist of official hosts, follows redirects manually (each hop re-checked) and enforces a size limit. Parsers exist for the ASVS CSV, CWE XML, CWE views (e.g. Top 25 view 1435), Markdown category lists and the FIRST CVSS v4.0 tables |
| Pinning | migration v2, `standards.store` | `standards_catalogs` (immutable: trigger), `assessment_catalog_pins` (immutable; a pinned version cannot be deleted), `standards_import_log`, `requirement_exclusions`. `safe assess --catalog ID[@VERSION]` pins versions at creation. Draft and synthetic catalogs are pinned only with an explicit flag |
| Applicability and coverage | `standards.coverage` | Level, section, tag and id selection; justified additions and exclusions; coverage matrix with all five states. No result means NOT TESTED, PASS needs evidence, FAIL wins, and simulated results never count as assurance |
| Mappings | `standards.mappings` | Official and SAFE-authored mapping sets are versioned and attributed and never merged; ids are validated against the pinned catalogs |
| CVSS v4.0 | `standards.cvss4` | Strict vector parser; EQ1–EQ6 macrovectors; interpolation by severity distance, aligned line by line with the FIRST reference implementation (`cvss_score.js`, BSD-2-Clause), including its EQ3/EQ6 tie rule and JavaScript `Math.round`. The data tables are only ever loaded from the imported official artifact |
| CLI | `safe standards list/import/coverage/exclude/cvss`, `safe schemas export [--check]`, `safe assess --catalog` | See [cli-reference.md](cli-reference.md) |

## 2. The owner's additional requirements of 2026-12-02

| Requirement | Design | M2 schema / logic |
|---|---|---|
| Approval expiry, revocation, replay prevention, single-action binding (APR-11…13) | targets-and-testing-policies §5.6 | Nonce, `max_executions`, `ExecutionUse`, `evaluate_execution_start` (expiry checked at execution time, revocation, replay, other assessment or run epoch, binding change), `may_continue_execution` |
| Runtime identity revalidation immediately before execution (TGT-09) | §2.1 | The binding includes the target's immutable identity; enforcement is in M5 |
| Network destinations across redirects, DNS changes and unexpected endpoints (NET-01…05) | §4.4 | `DestinationPolicy` (redirects re-evaluated and never followed, DNS pinned per action), `check_destination`, `check_redirect` |
| Disposable environment snapshot, reset, recovery and cleanup (ENV-01…05) | §2.7 | `EnvironmentLifecycle` invariants: the inventory entry is recorded before the resource is created, a baseline is required before use, a reset is verified against the baseline fingerprint, `cleaned` requires every resource to be verified absent, and `cleanup_failed` must list the exact remaining ids |
| Replica vs production comparison (TGT-10) | §2.1 | `ReplicaProductionComparison` must cover all 11 dimensions. Each value records its source or `unknown`, and limitations are required for unknown or differing dimensions. It computes the applicability rating |
| Isolation proportional to risk (ISO-01…03) | §2.6 | `OperationSpec` (code that executes the target is never R0), `MIN_MACOS_ISOLATION`, and the effective plan reports `isolation_insufficient` |

## 3. Honesty rules kept

- No capability runs in this build: every effective-plan entry carries `not_implemented_in_this_build`,
  and its coverage state is NOT TESTED.
- `safe standards coverage` reports every applicable requirement as NOT TESTED, with the reason "no
  verification capability in this build".
- Synthetic catalogs (tests only) must use the `synthetic-` id prefix, are flagged everywhere and need
  `--allow-synthetic-catalog`.
- No official catalog content is vendored into the repository. Catalogs are imported at run time
  into the private state directory (standards-strategy §1.4).

## 4. Validation (2026-12-02, local)

| Check | Result |
|---|---|
| ruff check / format | clean (80 files) |
| mypy `--strict` | clean (60 source files) |
| pytest | **419 passed, 0 failed, 3 skipped**. The 3 skips are `tests/test_m2_official.py` (AC-M2-01/03), skipped because the official artifacts are not provided; they are **not validated** and not counted as passes. Branch coverage 88 % |
| Schema fixtures | 23 positive fixture files (all 8 target kinds), 69 negative invariant cases, JSON Schema drift check |
| Disclosure check (`--history`) | PASS. During M2 two checker refinements were made, each with regression tests: generic hostnames are no longer identifiers, and `name@1.2.0` version pins are no longer treated as e-mail addresses |
| `safe self-test` | PASS |

## 5. Open items at the M2 gate

1. **AC-M2-01 / AC-M2-03 — official artifacts.** These need the official files, and downloading them
   needs the owner's approval. The files are: the ASVS 5.0.0 CSV, the CWE list, CWE view 1435 (Top 25
   2025), the three FIRST CVSS v4.0 table files, and the FIRST examples page (reference vectors). The
   pinned hashes are recorded only after the files have been retrieved and checked. `tests/test_m2_official.py`
   then runs against copies kept outside the repository.
2. **Category-list descriptors** (OWASP Top 10 2025, API Security Top 10 2023, WSTG v4.2 checklist,
   MASVS v2.1.0). The parsers exist (Markdown categories), but the descriptors need the exact official
   file lists. Facts found so far: the Top 10 2025 files are under `2025/docs/en`, API 2023 under
   `editions/2023/en`, and the WSTG checklist JSON is on `master` with an unverified version. The MASVS
   v2.1.0 tag has controls only as Markdown files.
3. **CWE Top 25 ranks** are not in view 1435. SAFE records membership only and never infers ranks.
4. **JSON Schema validation of fixtures** uses Pydantic, which is the source of truth. No independent
   JSON Schema validator is installed, because adding one would need a new pinned dependency.
