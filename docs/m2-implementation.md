# M2 implementation — security standards engine and amendment schemas

Status: implemented and locally validated on 2026-12-02, including validation against the official
catalog artifacts (downloads authorized by the owner on 2026-12-02). The owner's list of intended
M2 capabilities is reconciled in [m2-requirements-reconciliation.md](m2-requirements-reconciliation.md).

M2 delivers data contracts and deterministic logic only. It adds no scanner, model provider,
runtime testing, network probing, exploit execution or console feature. Every assessment phase is
still simulated, and the security verdict is still `NOT_ASSESSED`.

## 1. What was built

| Area | Module | Content |
|---|---|---|
| Amendment schemas | `safe_framework.schemas` | Pydantic v2 models (closed, immutable) for target identities of all eight kinds; assessment targets with roles; runtime environments; the disposable-environment lifecycle and cleanup inventory; environment differences; the replica–production comparison; correlations; testing configuration and the effective plan; operation risk classes; the destination policy; authorization manifest v2; approval requests, decisions and execution uses; the validation state; finding targeting fields |
| v1 code constants | `schemas.policy` | `PRODUCTION_MAX_POLICY = P2`, `STAGING_MAX_POLICY = P4`, the macOS ceilings by isolation level, and the minimum isolation per risk class (R0 never needs a VM; native R3 needs I3) |
| Pure decision functions | `schemas.policy`, `schemas.network`, `schemas.approvals`, `schemas.targets` | `compute_effective_plan`, `environment_ceiling`, `isolation_sufficient`, `check_destination` / `check_redirect`, `evaluate_execution_start` / `may_continue_execution`, `validation_transition_allowed`, `ReplicaProductionComparison.applicability`. M5 enforcement will call these |
| JSON Schemas | `schemas/*.schema.json` | Draft 2020-12, generated from the models by `safe schemas export`. A test fails on drift |
| Catalog registry | `standards/descriptors/*.yaml` | Ten reviewed, hash-pinned descriptors: URL bound to an immutable revision where the publisher offers one, version, status, authority (official or SAFE-authored), licence, attribution, redistribution terms, parser and the source's item count |
| Verified import | `standards.store`, `standards.parsers`, `standards.fetch` | SHA-256 check (refused and logged on mismatch), strict parser, item-count check, crash-safe installation (staging directory, rename, then database commit; interrupted or rolled-back installs are moved to `.quarantine`, never deleted), `verify` re-hashes every installed catalog. Parsers: ASVS CSV, CWE XML (weaknesses, groupings/categories, views, usage guidance, deprecation references), CWE views, Markdown category lists, WSTG checklist JSON, MASVS YAML, SAFE-authored control YAML, FIRST CVSS tables. XML refuses DTDs and entities. YAML refuses aliases |
| CWE classification | `standards.cwe` | Weakness-only classifications; deprecated entries refused with MITRE-cited references; MITRE mapping usage applied |
| SAFE-authored baselines | `standards/authored/*.yaml` | Native macOS application baseline (29 controls) and shell-script and launchd-job baseline (18 controls). Labelled `safe-authored`, never presented as official standards |
| Pinning and binding | migrations v2 and v3, `standards.store`, `standards.profiles` | Immutable catalog versions and assessment pins; applicability profiles bound at creation and stored whole (immutable); owner NOT APPLICABLE and uncertainty records |
| Applicability and coverage | `standards.coverage`, `standards.assessment` | Cumulative levels, sections, tags, ids, justified additions and exclusions, applicability uncertainty; coverage with all five states and explicit denominators; cross-assessment containment; catalog-ordered deterministic rows |
| Exports | `standards.exports` | Canonical JSON (with a binding block for snapshot, manifest, catalog pin and profile) and CSV with formula-injection protection |
| Mappings | `standards.mappings` | Official and SAFE-authored sets, versioned, attributed, never merged; ids validated against pinned catalogs; ambiguous official ids refused |
| CVSS v4.0 | `standards.cvss4` | Strict parser; EQ1–EQ6; interpolation aligned line by line with FIRST `cvss_score.js` at the pinned revision; tables only from the imported official artifact |
| CLI | `safe standards list/import/coverage/exclude/uncertain/verify/licences/profiles/cwe/cvss`, `safe schemas export`, `safe assess --catalog/--applicability-profile` | See [cli-reference.md](cli-reference.md) |
| Local API | `GET /api/v1/standards`, `GET /api/v1/assessments/{id}/coverage` | Read-only, behind the M1 gateway. See [local-api.md](local-api.md) |

## 2. The owner's additional requirements of 2026-12-02

| Requirement | Design | M2 schema / logic |
|---|---|---|
| Approval expiry, revocation, replay prevention, single-action binding (APR-11…13) | targets-and-testing-policies §5.6 | Nonce, `max_executions`, `ExecutionUse`, `evaluate_execution_start`, `may_continue_execution` |
| Runtime identity revalidation immediately before execution (TGT-09) | §2.1 | The binding includes the target's immutable identity; enforcement is in M5 |
| Network destinations across redirects, DNS changes and unexpected endpoints (NET-01…05) | §4.4 | `DestinationPolicy`, `check_destination`, `check_redirect` |
| Disposable environment snapshot, reset, recovery and cleanup (ENV-01…05) | §2.7 | `EnvironmentLifecycle` invariants |
| Replica vs production comparison (TGT-10) | §2.1 | `ReplicaProductionComparison` (all 11 dimensions, value sources, limitations, applicability rating) |
| Isolation proportional to risk (ISO-01…03) | §2.6 | `OperationSpec`, `MIN_MACOS_ISOLATION`, `isolation_insufficient` in the effective plan |

## 3. Honesty rules kept

- No capability runs in this build: every effective-plan entry carries `not_implemented_in_this_build`,
  and every coverage row is NOT TESTED with the reason "no verification capability in this build".
- Official requirement text is imported unchanged. SAFE-authored baselines carry `safe-authored`
  authority in every catalog, row and export.
- Synthetic catalogs (tests only) use the `synthetic-` id prefix and need `--allow-synthetic-catalog`.
- No official catalog content is vendored into the repository.
- CWE Top 25 is membership only. Document order is never presented as a rank.

## 4. Validation (2026-12-02, local)

| Check | Result |
|---|---|
| ruff check / format | clean |
| mypy `--strict` | clean (65 source files) |
| pytest (full suite, official artifacts provided) | **465 passed, 0 failed, 0 skipped**; branch coverage 88 %. Without `SAFE_OFFICIAL_ARTIFACTS` the 13 official tests are skipped and reported as not validated |
| Official-artifact tests (`tests/test_m2_official.py`) | 13 passed, 0 skipped: AC-M2-01 (ASVS integrity, independent counts, CSV/JSON/flat-JSON agreement, normalization, reproducibility, corruption refusal, cumulative levels, L3 additions, historical binding); CWE 5.0 completeness, kinds, deprecations, hierarchy, classification rules; Top 25 membership; SAFE-authored CWE references; Top 10, API Top 10, WSTG, MASVS inventories; AC-M2-03 (reference revision, 63/64 examples plus the proven page error, severity scale and nomenclature from the specification) |
| Schema fixtures | 23 positive fixture files (all 8 target kinds), 69 negative invariant cases, JSON Schema drift check |
| Disclosure check (`--history`) | PASS |
| `safe self-test` | PASS |

## 5. Official artifact acquisition

The owner-authorized acquisition used `~/Claude/safe-m2-fetch-official.py` (it replaces the earlier
curl script, which did not validate redirect hosts and had no timeouts). Its private manifest lives
next to the artifacts in `~/SecurityAssessments/standards-artifacts/2026-12-02` and is never
committed. The public facts (revisions, hashes, counts, discrepancies) are in the descriptors and in
[standards-strategy.md](standards-strategy.md) §2.2.

## 6. Open items at the M2 gate

1. **AC-M2-03 (conditionally accepted by the owner 2026-12-02; exception resolved in M3).** FIRST's
   reference implementation, executed in isolation, gives 9.2 for the disputed vector, and the
   differential tests show 0 mismatches over more than 590,000 vectors: see
   [cvss-differential-validation.md](cvss-differential-validation.md). Original analysis: the criterion says "100 % of test vectors". SAFE matches 63 of the 64
   published example scores. The 64th (log4shell, labelled "Base", 8.2) contradicts FIRST's own
   lookup table: the vector is the maximal vector of macrovector `010200`, whose table value is
   9.2, and SAFE computes 9.2. The test pins exactly this one documented exception, so any new
   mismatch fails. The owner decides at the gate whether this satisfies AC-M2-03.
2. **SAFE-authored baselines** need the owner's content review (AC-M3-11 records it).
3. **CWE Top 25 ranks** are not in view 1435. SAFE records membership only.
4. **Fixtures are validated through Pydantic only.** Pydantic is the source of truth. No
   independent JSON Schema validator is installed, because that would need a new pinned dependency.
5. **Hosted CI and Linux validation** are still pending; no push is authorized.
