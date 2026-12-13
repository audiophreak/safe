# R7 — Independent effectiveness validation of the standalone deterministic profile (pre-registration)

*Registered 2026-12-13, before the held-out set exists. Thresholds, metrics and the procedure below are fixed now and
are not changed after any result is seen. A result that misses a threshold is reported as NOT MET; SAFE's rules and
methods are not tuned against this set (a later fix would need a new, separately authored held-out set).*

Scope: the revised standalone supported profile (issue #5, owner revision 2026-12-13; see
[standalone-readiness-program.md](standalone-readiness-program.md)): deterministic static assessment (SAST, SCA,
secrets, SBOM, IaC), requirement-level standards verification (R4), findings, remediation verification, release
governance, evidence integrity and reporting. No AI, no dynamic testing, no real operational application.

## 1. Held-out set (to be authored independently)

- **Author:** an isolated author (a separate agent with no access to SAFE's scanner rules, rule packs, the ASVS
  method criteria file, earlier held-out or development fixtures, or any evaluation result). The author receives
  only the public supported-profile description (languages, ecosystems, IaC types) and the list of ASVS requirement
  ids and titles that have a SAFE method (`safe standards methods`, without CWE sets or rule patterns).
- **Content:** three purpose-built multi-component reference applications, each as a vulnerable variant and a
  hardened twin (six fixtures), written as `tests/heldout_r7_v1.py` in the format of `tests/heldout_fixtures.py`:
  - **A:** a Python web API with a background worker, `requirements.txt`, Dockerfile and Compose file;
  - **B:** a JavaScript/TypeScript (Node) service, `package-lock.json`, Kubernetes manifests;
  - **C:** a mixed repository (Python service, JavaScript front end, Terraform), additionally containing a file in a
    language without SAFE SAST rules and a lockfile of an ecosystem without an offline database.
- **Ground truth per planted condition:** id, CWE, category (`sast`, `secrets`, `sca`, `iac`, `logic`, …),
  `deterministic` (whether the class is in the supported deterministic profile), rationale, the author's expected
  severity, and the ASVS 5.0.0 requirement ids the condition violates (only from the published method list; may be
  empty). Logic flaws are included as expected misses (`deterministic: False`) to keep recall honest.
- **Synthetic secrets** are built with `tests.synthetic_secrets.assemble(...)`. Hardened twins fix every planted
  condition with the idiomatic secure pattern.
- **Freeze:** the author records a freeze date in the file. The file is committed before the first run and never
  edited afterwards; if a harness defect must be corrected, the correction is recorded with its reason and no
  ground-truth item changes.

## 2. Procedure

1. Commit this plan (done before the set exists), then the held-out file and the harness (`tests/test_r7_effectiveness.py`).
2. One evaluation run in the consolidated validation with the pinned scanners and fresh databases, Standard depth,
   static, the official ASVS 5.0.0 catalog pinned (synthetic ASVS-5.0.0-shaped catalog only when the official
   artifact is unavailable; then T6 is reported as measured on the synthetic catalog).
3. Results are written to the validation run (`r7-effectiveness.json`) and recorded in the readiness report as
   measured, MET or NOT MET.

## 3. Metrics and registered thresholds

| # | Metric | Threshold |
|---|---|---|
| T1 | Recall of deterministic ground-truth items (TP / (TP + FN); unsupported items reported separately) | ≥ 90 % overall, and ≥ 80 % in each of `sast`, `secrets`, `sca`, `iac` that has ≥ 3 items |
| T2 | Hardened twins | 0 confirmed (source-confirmed) High/Critical findings; ≤ 3 `suspected_vulnerability` findings per hardened fixture |
| T3 | Precision of findings on vulnerable fixtures (M8 strict definition: every finding not matched to a ground-truth item counts against precision) | ≥ 0.80 |
| T4 | Severity: SAFE severity of matched deterministic items within one level of the author's expected severity | ≥ 90 % (exact agreement reported) |
| T5 | Reproducibility: a second assessment of each vulnerable fixture yields identical normalized findings and identical ASVS coverage states | 100 % |
| T6 | Standards verification (R4), over every (fixture × requirement with a SAFE method) pair: expected **FAIL** when a deterministic ground-truth item of that fixture names the requirement; otherwise expected **PARTIALLY VERIFIED** when the fixture contains files in a language the method covers (language-independent methods: when their scanner applies), else **NOT TESTED** | agreement ≥ 90 %; 0 PASS rows; 100 % of requirements without a method NOT TESTED; every FAIL row cites ≥ 1 finding and every PARTIALLY VERIFIED row lists its gaps |
| T7 | Remediation verification: on each vulnerable fixture, fixes are claimed for its matched deterministic findings, then the hardened twin is committed as the next version and re-assessed | 0 false `fixed_verified` (a finding still present, or present on another line in the same file, is never verified); ≥ 90 % of truly fixed claims `fixed_verified` |
| T8 | Release decisions: SAFE's gate decision equals the decision derived independently from the documented precedence (governance/model.py) for every held-out assessment; no vulnerable fixture receives GO or CONDITIONAL GO | 100 % |
| T9 | Evidence integrity: `safe verify` passes on every held-out assessment; after one stored evidence file is altered, it fails | 100 % |
| T10 | Report privacy: shareable exports of the vulnerable fixtures contain none of the synthetic secret values | 0 occurrences |
| T11 | Honest reporting of untested scope: no requirement is PARTIALLY VERIFIED on the strength of files in a language without SAFE SAST rules; the dependency result of fixture C is never clean while its unsupported-ecosystem lockfile is present | 100 % |

Objective exclusions fixed now: a dependency advisory whose OSV `published` date is later than the ground-truth
freeze date is excluded from T1–T3 and T6 and reported separately (the database is a dated snapshot). Nothing else
is excluded after the run.

## 4. What this validation does not show

Known-fixture detection is not evidence of general detection effectiveness. Purpose-built applications are smaller
and more regular than real systems. Live-model effectiveness, dynamic testing, authenticated workflows and every
deferred capability are out of scope and remain unmeasured. Operational properties outside the table (isolation,
cancellation, recovery, installation, upgrade, backup, console and CLI behaviour) are validated by the existing test
suites and validation steps, mapped in the readiness report.
