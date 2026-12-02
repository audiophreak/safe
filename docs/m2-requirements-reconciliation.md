# M2 requirements reconciliation (2026-12-02)

The owner's comprehensive M2 assignment was not included in the M2 authorization message. M2 was
first implemented against the roadmap's M2 section and AC-M2-01…09. On 2026-12-02 the owner listed
the intended M2 capabilities explicitly. This document classifies each one against the code and
tests as they stand after the reconciliation work. Material omissions found were implemented in M2
rather than deferred. A capability that legitimately belongs to a later milestone names that
milestone's acceptance gate.

Classification key: **Implemented and verified**; **Implemented, incompletely verified**;
**Partial**; **Reference-only**; **Not implemented**; **Deferred** (with the gate).

"Verified" means verified by automated tests run locally on 2026-12-02 (see §3). Tests marked
*official* run against the owner-authorized official artifacts in the private directory
`~/SecurityAssessments/standards-artifacts/2026-12-02`; they are skipped (and reported as not
validated) when that directory is not provided.

## 1. Capability classification

| # | Capability | Classification | Where | Evidence (tests) | Notes / gaps |
|---|---|---|---|---|---|
| 1 | Versioned standards registry | Implemented and verified | `standards/descriptors/*.yaml`, `standards_catalogs` (immutable rows), `safe standards list` | `test_committed_descriptors_are_valid_and_licensed`, pinning tests | 10 descriptors, all hash-pinned with expected item counts |
| 2 | Authoritative ASVS 5.0.0 acquisition and import | Implemented and verified | ASVS descriptor bound to commit `5cf9b03` (tag `v5.0.0_release`) | *official* `test_asvs_source_integrity_and_independent_counts`, `test_asvs_import_normalization_and_reproducibility` | Found during reconciliation: `v5.0.0` in the ASVS repository is a mutable **branch**; the descriptor previously pointed at it. The in-product `--fetch` path is tested only with a mocked transport; the real acquisition used the reviewed fetcher (§2) |
| 3 | Official catalog completeness validation | Implemented and verified | `expected_item_count` checked on import; independent counts in tests | *official* ASVS CSV = nested JSON = flat JSON (345 requirements, all fields); CWE kinds and deprecations counted with ElementTree | Counts are taken from the artifacts by independent code, not from AI summaries |
| 4 | Exact versioned control identifiers | Implemented and verified | `versioned_id()` → `owasp-asvs@5.0.0:1.2.5`; every coverage row and export | `test_exports_are_deterministic_and_formula_safe`, *official* ASVS import test | Bare ids are never exported without catalog and version |
| 5 | Cumulative ASVS assurance-level selection | Implemented and verified | `ApplicabilitySelection.max_level`; profiles `web-asvs-l1/l2/l3` | *official* `test_asvs_cumulative_levels_and_additional_l3`: L1 70, L2 253, L3 345 | |
| 6 | Selection of additional Level 3 requirements | Implemented and verified | `additional_ids` (+ mandatory justification) | *official* same test: L2 + 3 justified L3 = 256; unjustified refused | |
| 7 | MITRE CWE registry and validated weakness classifications | Implemented and verified (validator); finding-pipeline use **Deferred** to M3 | `mitre-cwe` 5.0 import, `standards/cwe.py`, `safe standards cwe` | *official* `test_cwe_import_completeness_kinds_and_deprecations`, `test_cwe_classification_rules_on_official_data`; synthetic `test_cwe_entries_kinds_usage_and_deprecation_guidance` | No findings exist before M3; recording validated CWE classifications on findings is gated by **AC-M3-10** |
| 8 | Deprecated CWE identifiers and replacement guidance | Implemented and verified | `refs.deprecation_references` (ids cited by MITRE's own deprecation text) | *official* CWE-1187 → CWE-908 | SAFE never chooses a replacement; entries whose text cites none say so |
| 9 | Deterministic CVSS 4.0 parsing, scoring and validation | Implemented and verified (AC-M2-03) | `standards/cvss4.py`; tables from FIRST at revision `c5b0d409` | *official* `test_cvss_matches_first_examples` (63/64 published pairs equal; the 64th is a proven page error, §2.3), `test_cvss_documented_page_error_is_proven_by_first_data`, `test_cvss_severity_scale_and_nomenclature_match_the_specification`, `test_cvss_reference_revision_is_the_reviewed_one` | FIRST's `cvss_score.js` was reviewed line by line at the same revision as the tables; it was not executed (downloaded content is never executed) |
| 10 | SAFE-authored native macOS control baseline | Implemented, incompletely verified | `standards/authored/safe-macos-native-baseline-1.0.0.yaml` (29 controls) | `test_packaged_baselines_import_and_are_labelled`; *official* `test_safe_authored_cwe_references_exist_in_official_cwe` | Labelled `safe-authored`, never official (STD-04). Content needs owner or expert review. The checks that verify these controls arrive in M3 (static/configuration, **AC-M3-11**) and M5 (dynamic) |
| 11 | Shell-script and LaunchAgent controls | Implemented, incompletely verified | `safe-shell-launchagent-baseline-1.0.0.yaml` (18 controls) | as #10 | as #10. The *official* CWE test found that CWE-377 is deprecated in CWE 5.0; the references were corrected to CWE-378/379/459 |
| 12 | Standards licensing and redistribution records | Implemented and verified | descriptor fields; `safe standards licences`; `GET /api/v1/standards`; third-party-licensing | descriptor test (every catalog has a licence and attribution) | Official content is never vendored; only SAFE's own Apache-2.0 baselines ship in the package |
| 13 | Deterministic requirement applicability | Implemented and verified | `standards/coverage.py` | selection tests (synthetic and *official*) | Selections that name unknown ids are refused |
| 14 | Explicit applicability uncertainty and scope exclusions | Implemented and verified | `Applicability.UNCERTAIN`; profile `uncertain_ids`; `safe standards uncertain`; `requirement_uncertainties` (migration v3); justified exclusions | `test_summary_states_denominators_and_keeps_uncertain_in_them`, CLI test | Uncertain requirements stay in the denominator as NOT TESTED; only a recorded NOT APPLICABLE decision removes them |
| 15 | Evidence-backed verification states | Implemented and verified (rules); result producers **Deferred** to M3–M5 | `RequirementResult` (PASS needs evidence, FAIL needs a finding or evidence, partial lists gaps, simulated never counts) | AC-M2-04 tests | No component produces results in M2; coverage reports "no verification capability in this build" |
| 16 | Cross-assessment evidence containment | Implemented and verified | results carry `assessment_id`; coverage refuses foreign results, evidence ids not recorded for the assessment, and finding ids outside the supplied set | `test_cross_assessment_results_evidence_and_findings_are_refused` | The findings store arrives in M3; until then finding containment applies when a finding set is supplied |
| 17 | Target snapshot and catalog version binding | Implemented and verified | assessment fingerprint includes catalog pins and profile; coverage binding block names snapshot commit/hash, manifest hash, config hash, pin and source revision | *official* `test_asvs_historical_assessment_binding`, pinning tests | |
| 18 | Historical assessment reproducibility | Implemented and verified | immutable pins; full profile stored at binding; byte-identical exports | `test_profile_binding_coverage_and_immutability`, *official* binding test, earlier pin test with a newer catalog version | |
| 19 | Deterministic coverage calculations | Implemented and verified | catalog-ordered rows; integer arithmetic | export determinism test | |
| 20 | Explicit coverage denominators | Implemented and verified | `CoverageMatrix.summary()` | `test_percent_is_exact_half_up`, summary test | Denominator = selected − NOT APPLICABLE (uncertain included); stated in every export |
| 21 | JSON and CSV coverage exports | Implemented and verified | `standards/exports.py`; `safe standards coverage --format json|csv [--output]`; API `?format=` | export and CLI tests | Output files are created new (never overwrite), mode 0600 |
| 22 | CSV formula-injection protection | Implemented and verified | `neutralize_cell` (`= + - @`, tab, CR, LF, full-width forms, after leading blanks) | 11 parametrized cases + export test | |
| 23 | Assessment profile integration | Implemented and verified | applicability profiles (`standards/profiles/*.yaml`), `safe assess --applicability-profile`, binding table (migration v3, immutable) | profile binding test, *official* ASVS L2 binding | Assessment depth (quick/standard/deep) deliberately does not imply an applicability profile; the owner chooses one |
| 24 | Secure CLI and appropriate local API operations | Implemented and verified | CLI commands (cli-reference); API `GET /api/v1/standards`, `GET /api/v1/assessments/{id}/coverage` behind the M1 gateway | CLI tests; `test_api_standards_and_coverage_are_read_only_views` | Catalog import, exclusions and uncertainty are owner actions on the CLI only; the console UI is M6 (**AC-M6**) |
| 25 | Transactional database migrations | Implemented and verified | one `BEGIN IMMEDIATE` per migration, checksums, backup before migrating; v3 added | `test_migration_failure_rolls_back_completely`, upgrade test | |
| 26 | Catalog installation integrity and failure recovery | Implemented and verified | staging directory → rename → commit; orphan and rollback quarantine (never deleted); `safe standards verify` | `test_interrupted_install_is_quarantined_and_recovered`, `test_failed_commit_leaves_no_installed_files`, `test_verify_detects_tampering`, `test_verify_handles_multi_file_bundles` | |
| 27 | Requirements traceability | Implemented (documentation) | `requirements-traceability.md` | reviewed | |
| 28 | Updated risk register | Implemented (documentation) | `risk-register.md` R-24…R-28 | reviewed | |
| 29 | Target and testing-policy schemas of the amendment | Implemented and verified | `safe_framework.schemas`, `schemas/*.schema.json` | `test_m2_schemas.py`, `test_m2_policy.py` | |
| 30 | AC-M2-07 and AC-M2-08 | Implemented and verified | as #29 | 23 positive fixtures, 69 negative cases | |
| 31 | Preservation of M1 behaviour | Verified | full regression | full suite (§3) | |

## 2. Catalog status after reconciliation

| Catalog | Version | Status | Basis |
|---|---|---|---|
| OWASP ASVS | 5.0.0 | **Fully imported**, requirement-level coverage | official CSV at commit `5cf9b03`; 345 requirements |
| MITRE CWE | 5.0 | **Fully imported** (weaknesses, groupings, views) | `cwec_v5.0.xml.zip`; 1477 entries |
| CWE Top 25 | 2025 | **Imported as membership** (no ranks) | view 1435 generated with CWE 5.0 |
| FIRST CVSS v4.0 tables | 4.0 | **Fully imported**; scoring validated | `cvss-v4-calculator@c5b0d409` |
| OWASP Top 10 | 2025 | **Imported as categories** (classification and mapping only; no requirement-level coverage) | ten category files at `OWASP/Top10@3a31f35` |
| OWASP API Security Top 10 | 2023 | **Imported as categories** | ten risk files at `OWASP/API-Security@33cea37` |
| OWASP WSTG | 4.2 | **Imported as test ids** (reference; one ambiguous id) | `checklist.json` at tag `v4.2` |
| OWASP MASVS | 2.1.0 | **Fully imported** (24 controls); mobile only, never a native macOS standard (STD-04) | release asset `OWASP_MASVS.yaml` |
| SAFE native macOS baseline | 1.0.0 | **SAFE-authored**, packaged | this repository |
| SAFE shell/launchd baseline | 1.0.0 | **SAFE-authored**, packaged | this repository |
| NIST SSDF | 1.1 | **Reference-only** (verified reference and version) | standards-strategy §2 |
| SLSA | 1.2 | **Reference-only** | standards-strategy §2 |
| CycloneDX | 1.7 | **Deferred** to M3 as an output format (**AC-M3-06**) | |
| SARIF | 2.1.0 | **Deferred** to M3 (import) and M7 (export, **AC-M7-03**) | |

### 2.1 Discrepancies investigated

1. **ASVS `v5.0.0` is a branch.** The repository's `v5.0.0` ref was a branch with commits on the
   retrieval day. The release tag is `v5.0.0_release` (commit `5cf9b03`, release published
   2025-05-30). The descriptor now binds to that commit.
2. **ASVS release asset vs repository CSV.** The release asset is 105,446 bytes and the repository
   file is 105,100 bytes. The contents are identical after CRLF→LF normalization. The repository
   file at the release commit is pinned, and the test proves the equivalence.
3. **CWE 5.0 renamed categories to groupings** (schema `cwe-8`). The parser handles both forms.
4. **WSTG 4.2 duplicate id.** `WSTG-INPV-13` names both "Testing for Buffer Overflow" and "Testing
   for Format String Injection". The id is kept as one item tagged `ambiguous-id` listing both
   names. Mappings to it are refused.
5. **FIRST examples page errors.**
   - In the log4shell example, the table labelled "v4.0 Base" shows 8.2 for
     `AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`. That vector is the
     highest-severity vector of macrovector `010200`, so its score is the lookup value. FIRST's
     own `cvss_lookup.js` gives 9.2, and SAFE computes 9.2.
   - The same page publishes the `E:P` variant (macrovector `010210`) as 8.2, which equals that
     lookup value. The 8.2 is the Base+Threat score shown under a Base label.
   - Several prose summary lines on the page also disagree with their own tables (for example
     table 9.3 vs prose 9.4). SAFE is compared with the table values only.
6. **CWE-377 deprecated.** A SAFE-authored reference to CWE-377 was caught by the official CWE
   test and replaced (see #11).

## 3. Validation record

See `m2-implementation.md` §4 and the PROJECT-STATUS ledger for the full validation results.
