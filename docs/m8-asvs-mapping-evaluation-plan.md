# M8 ASVS mapping: bounded remediation and evaluation plan (Stage D)

- **Status:** registered 2026-12-05, before the independent set was read by the implementer and before any model
  response was collected. Changing a rule after responses exist requires a new independent set.
- **Relates to:** ADR-0046 (standards-grounded requirement mapping), ADR-0045, docs/m8-stage-c-plan.md,
  docs/m8-asvs-root-cause.md, AC-M8-01 (ASVS mapping accuracy ≥ 90 %).

## 1. Baseline (preserved, never rescored)

Stage C, review prompt v2, frozen corpus v1: **38/44 = 86.4 % — NOT MET**. These are 44 observations of 18 unique
held-out items: svc-beta was reviewed three times (consistency runs) and svc-gamma once. The record, the responses and
the scores stay as they are. The six misses and their causes are analysed in docs/m8-asvs-root-cause.md.

## 2. What is evaluated

SAFE's **grounded mapping** (ADR-0046): after the review, the independent challenge model receives each candidate
finding with candidate requirements that SAFE retrieved deterministically from the pinned official ASVS 5.0.0 catalog,
with their authoritative text. It selects requirements from those candidates, citing requirement text, or answers
`not_applicable` / `unresolved`. SAFE validates every selection deterministically: catalog, version, identifier,
candidate membership, and the cited text. The reviewer's identifiers, proposed from memory, are recorded as the
recollection baseline. They are never SAFE's final mapping.

The implementation is frozen at the commit recorded in the Stage D manifest. The manifest binds the prompts, the
mapping module and the evaluation sets by sha256.

## 3. Evaluation sets

| Set | Targets | Ground truth | Independence |
|---|---|---|---|
| A. Regression | corpus v1 held-out: svc-beta, svc-gamma (one Deep session each, on the Stage C static assessments) | frozen v1: one ASVS id per item, unchanged | **None.** The implementer knows the missed items. A result here shows regression improvement only |
| B. Independent | asvs-independent-v1: svc-eta (Flask), svc-theta (Express), svc-iota (FastAPI); one Deep session each | authored by a context-isolated agent that saw neither SAFE's code nor corpus v1. Then a separate agent mapped every item **blind** (no author mapping visible) and reconciled. Frozen by sha256 before any response | Authored and reviewed independently of the implementation. Both agents are language models; the owner may review the frozen set |

### Ground-truth rules for set B (fixed before reading the set)

- **Acceptable ids** of an item = the ids that both the author and the reviewer accept after reconciliation.
- **applicable**: both say applicable, and at least one id is common to both.
- **not_applicable**: both say no ASVS 5.0.0 requirement applies.
- **ambiguous**: any other combination, including "uncertain" from either party or no common id. Ambiguous items are
  excluded from the accuracy denominator and reported with their reasons.
- Anchors, CWE and severity are the author's. The reviewer may flag a defect. A flagged item is ambiguous unless the
  author's own text resolves it.

## 4. Scoring (both sets)

- **Unit:** one unique item, observed once. No repeated observations are taken in Stage D.
- **Attribution:** one-to-one (each AI finding counts for at most one item). This is the primary measure. The window
  method is reported alongside.
- **Final mapping of an item** = the grounded mapping of the attributed finding: its status and its validated
  requirement ids.
- **Semantic mapping accuracy (acceptance metric):**
  - Denominator: applicable items that the AI detected.
  - Correct: the status is `mapped` and at least one validated id is acceptable. For set A, acceptable means the
    frozen v1 id.
  - Threshold: **≥ 90 %, unchanged.**
- **Reported alongside, each with its raw denominator:**
  - **Mapping completeness:** detected applicable items with status `mapped`.
  - **Incorrect mappings:** items mapped with no acceptable id. Also reported: the count of mapped ids that are not
    acceptable (extra ids) and id-level precision.
  - **Unsupported mappings:** selections rejected by SAFE's validation (unknown id, outside the candidates, citation
    not in the requirement text).
  - **Unresolved and not_applicable answers** on applicable items. These are not correct.
  - **Not-applicable items (set B):** correct when no requirement is mapped. Reported separately and not part of the
    acceptance metric. A mapping on such an item is also counted as an incorrect mapping.
  - **Detection recall** (context), **candidate retrieval recall** (an acceptable id was among the candidates SAFE
    supplied; computed after the run from the recorded request evidence) and the **recollection baseline** (the
    reviewer's own identifiers, scored the same way).
- **Acceptance:**
  - The ASVS mapping criterion is **met only if** set B reaches ≥ 90 % on a denominator of at least 20 detected
    applicable items. With fewer than 20, the sample is too small and the criterion is **not met**.
  - Set A is reported as regression evidence. It cannot meet the criterion on its own.

## 4a. Secondary measurements on set B (registered with this plan)

Set B was authored independently of SAFE and of the final-severity definition (ADR-0040, 2026-12-04). It therefore
also yields **independent** evidence for two criteria whose earlier results were qualified:

- **Final evidence-supported severity** (exact ≥ 70 %, within one level ≥ 95 %). The definition is the registered
  one; the set's severities are the author's.
- **Deep held-out detection recall** (≥ 75 %), one-to-one and window method, AI-only and combined.

Both are reported per set with raw denominators. Neither replaces an earlier result.

## 5. Integrity

- No tuning against set B. Its ground truth was authored after this plan, by an isolated agent, into a private
  staging directory. The implementer read it only after the mapping implementation was committed. Any change to the
  mapping prompt, schema, retrieval or validation after the set is frozen invalidates set B for acceptance.
- Retrieval parameters were fixed a priori: 8 retrieved candidates per finding, plus the reviewer's own catalog-valid
  identifiers, at most 10 in total.
- Corpus v1, the Stage C responses and the Stage C scores are never edited.
