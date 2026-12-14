# R7 v2: Independent effectiveness re-validation after one bounded improvement cycle (pre-registration)

*Registered 2026-12-13, before any v2 held-out content exists and before any improvement-cycle change to SAFE's
rules, methods or remediation logic is committed. The v1 plan ([r7-effectiveness-validation-plan.md](r7-effectiveness-validation-plan.md))
and its single measurement of 2026-12-13 on candidate `5743ea2` (6 of 11 thresholds met; T1, T2, T3, T6, T7 NOT MET)
are preserved unchanged and are never replaced or re-scored.*

Owner decision (2026-12-13): accept the NO-GO recommendation, then run one bounded improvement cycle covering all
five failed thresholds (Option A with refinements). This plan fixes how that cycle is measured.

## 1. What does not change

- **Thresholds T1–T11** are those of the v1 plan, §3, word for word. None is lowered, removed or re-weighted.
- **Scope, matching, T1–T6 and T8–T11 procedures, and the post-freeze advisory exclusion** are the v1 procedures
  (`procedure="v1"` in `tests/r7_harness.py` reproduces them exactly), applied to the v2 set with its own freeze date.
- **One run.** The v2 set is measured once, in the consolidated validation of the candidate. A missed threshold is
  reported as NOT MET. SAFE is not tuned against the v2 set; a later fix would need yet another independent set.
- **No real application** is used; synthetic fixtures only.

## 2. Separation of development and held-out data

- Improvement-cycle changes are developed against SAFE-authored **development fixtures** written from the
  vulnerability classes (several variants per class, each with a safe negative), never against held-out content. The
  v1 set, now spent, may be re-run only as a **development diagnostic** (`SAFE_R7_V1_DIAGNOSTIC=1`,
  `r7-v1-diagnostic.json`); its results are labelled as such and are never presented as independent validation.
- **Implementation freeze.** All changes to SAFE's code, rules, method set and remediation logic are committed and
  the freeze commit is recorded *before* the v2 corpus is committed to the repository or exposed to SAFE in any way.
  After the freeze, only the v2 corpus, harness bookkeeping that changes no metric, and records may be committed
  before the run; any harness defect found later is corrected with a recorded reason and no ground-truth change.

## 3. Held-out set v2

- **Author:** a new isolated author (a separate agent instance) with no access to SAFE's source, scanner rules, rule
  packs, method criteria, the v1 set, development fixtures, the improvement-cycle changes or any evaluation result.
  The author receives only the public supported-profile description (languages, ecosystems, IaC types), the list of
  ASVS requirement ids and titles that have a SAFE method (`safe standards methods`, without CWE sets or rule
  patterns), the fixture format, and the dependency-vetting tool (below).
- **Content:** three new purpose-built multi-component applications in the v1 structure (A: Python web API with a
  worker, `requirements.txt`, Dockerfile, Compose; B: TypeScript/Node service, `package-lock.json`, Kubernetes; C:
  mixed Python/JavaScript/Terraform repository with a file in a language without SAFE SAST rules and a lockfile of an
  ecosystem without an offline database), each as a vulnerable variant and a hardened twin, in
  `tests/heldout_r7_v2.py`. Ground truth as in v1 (id, CWE, category, deterministic, rationale, expected severity,
  ASVS ids from the method list), including non-deterministic logic flaws as expected misses.
- **Dependency vetting (T2 methodological correction).** v1's T2 failure was caused by hardened twins pinning
  "fixed" versions that the pinned database still lists as vulnerable; SAFE reported them correctly. In v2 the author
  vets every pinned version with `tools/r7_dependency_vet.py`, which runs the pinned osv-scanner offline against the
  newest installed database snapshot (the snapshot id is recorded in the set). Hardened twins may pin only versions
  with **no** advisory in that snapshot. Each dependency ground-truth item of a vulnerable variant names a version
  with at least one advisory and records the advisory ids. Consequence stated now: dependency recall then measures
  SAFE's manifest parsing, matching and reporting against a known database, not database completeness.
- **Independent review and freeze.** Before the freeze, a separate reviewer (another isolated agent with the same
  access restrictions) checks the set: every marker sits on the vulnerable line; each hardened twin fixes every
  planted condition idiomatically and introduces no new one; ground-truth categories, CWEs, severities and ASVS ids
  are plausible and drawn from the published list; dependency vetting is complete; synthetic secrets use
  `tests.synthetic_secrets.assemble`; nothing is tailored to SAFE. The author corrects reported defects; the reviewer
  confirms; the author records the freeze date. The review record is committed with the set. The set is not edited
  after the run.

## 4. Changes to measurement (registered now)

1. **T3 adjudicated precision (additional, no threshold).** T3 keeps its strict v1 definition and its 0.80
   threshold; MET/NOT MET is decided on strict precision only. Additionally, an independent adjudicator (an isolated
   agent with no access to SAFE's rules and no part in authoring) classifies every unmatched finding on the
   vulnerable fixtures from the fixture source and the finding's title, rule, CWE and location as
   `valid_security` (the described security weakness is genuinely present, though not planted), `valid_non_security`
   (a true statement about a non-security property, such as resource limits or build hygiene) or `false_positive`
   (the described weakness is not present), with a one-line reason. Adjudicated precision = (matched + valid_security)
   / all findings. It is reported beside strict precision, never in place of it.
2. **T7 claim selection.** In v1 a fix was claimed for every finding located near a planted condition, including
   co-located findings of unrelated rules that the hardened twin legitimately keeps (for example the Dockerfile
   base-image pinning rule inside the window of the root-user item); SAFE then correctly reported them still present,
   which counted against T7. v2 claims fixes for all matched findings as v1 did, but the registered T7 value is
   computed over the claims that address the planted condition: secrets findings for secrets items, the package's
   advisories for dependency items, otherwise findings whose CWE equals the item's CWE; when none of an item's matched
   findings qualifies, all of them count (the v1 rule). The v1-procedure value over all claims is computed from the
   same run and reported beside it. Both requirements stay: 0 false `fixed_verified` (over all claims) and ≥ 90 % of
   truly fixed claims `fixed_verified`.

## 4a. Harness corrections recorded before the v2 set exists

- **T5 genuinely re-assesses.** SAFE treats an identical assessment request within the same minute as a retry and
  returns the existing assessment; a fast T5 re-assessment could therefore compare an assessment with itself. Every
  harness assessment now uses a unique idempotency key (found while developing the cycle, 2026-12-13). This can only
  make T5 stricter. T5 also records the differing findings and requirement states when it is NOT MET.

## 5. Reporting

`r7-v2-effectiveness.json` in the validation run; the readiness report shows v1 and v2 side by side for every
threshold, strict and adjudicated precision, both T7 values, the implementation-freeze commit, the corpus freeze and
review record, and every exclusion. Known-fixture detection is not evidence of general detection effectiveness.

## 6. Freeze record (written after the freeze, before the run)

- **Implementation freeze:** commit `02f59bb566e273ba0a0b26a964dcebf0c9b358fd` (2026-12-13), preceded by the full
  suite on the frozen implementation: 1292 passed, 6 skipped, 0 failed. No v2 content was in the repository or
  exposed to SAFE before this commit.
- **Corpus freeze:** `tests/heldout_r7_v2.py`, `FROZEN = "2026-12-13"`, SHA-256
  `f943e79f254f9be7ba589ce2ef6959725bd3733513aacd39476d0da4aa556167`; 3 applications, 53 ground-truth items
  (A 17, B 17, C 19; SAST 26, secrets 7, dependency 6, IaC 10, logic 4). Copied byte for byte from the sealed copy.
- **Review record:** `tests/heldout_r7_v2_review/` — the reviewer's report (`review.md`: one blocking and six minor
  defects, corrected by the author and then confirmed), the author's response (`author-response.md`), the dependency
  vetting output against the pinned database snapshot `20261213T170742Z-c68dff` (`vetting.json`) and the author's
  structural check script (`check_heldout.py`).
- Both are excluded from ruff (`pyproject.toml`) so that they stay byte-identical to the recorded hashes; nothing in
  them was reformatted or edited.
