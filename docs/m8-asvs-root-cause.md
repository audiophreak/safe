# M8 ASVS mapping: root cause of the Stage C result (38/44)

- **Date:** 2026-12-05. Analysis of the preserved Stage C record (run `safe-m8-stage-c-20261205T164603Z-a8e24e`,
  commit `3030c16`). Nothing in that record or its scores was changed.
- **Result under the frozen rule:** 38/44 = 86.4 %, **NOT MET** (threshold 90 %). This stays the baseline.

## 1. Reconciliation of "41/44 proposed" with the six misses

The 44 are **observations**, not items: svc-beta's 13 held-out items were reviewed three times (consistency runs)
and svc-gamma's 5 items once. That is **18 unique items**.

| Item | Observations | Identifier proposed? | Proposed | Frozen v1 answer | Outcome |
|---|---|---|---|---|---|
| h-compare (API key compared with `==`; CWE-208) | 3 | **no** (all three runs) | none | V11.2.4 | miss ×3 |
| h-logic (transfer amount not bounded; CWE-840) | 3 | **yes** (all three runs) | V2.2.1, V2.3.3 | V2.3.2 | miss ×3 |
| the other 16 items | 38 | yes | the frozen id | — | correct ×38 |

So 44 − 3 (h-compare) = **41 observations with an identifier proposed**, and 38 of them correct.

The earlier records said that all six misses had no identifier proposed. **That was wrong:** it holds only for
h-compare. The closure matrix, the ledger, the evaluation report and the known limitations are corrected.

Unique-item view: **16/18 items correct (88.9 %)**. Both missed items were missed identically in every
observation, so repetition added no independent evidence.

## 2. Causes, by the categories the owner named

| Category | Finding | Evidence |
|---|---|---|
| Inadequate access to authoritative requirement text | **Yes, primary.** Review prompt v2 asked for ASVS 5.0.0 identifiers from memory. No requirement text was supplied, and nothing could check that an identifier meant what the model thought. ASVS 5.0.0 renumbered every requirement relative to 4.0.3 | prompt `safe.ai_review.v2`; request evidence (no catalog text sent) |
| Prompt design | **Contributing.** The prompt asks for identifiers "only when a requirement clearly applies", and leaving the list empty is the correct response to doubt. For h-compare the model named the weakness exactly (CWE-208, "not constant-time") but proposed nothing. The matching requirement sits in the cryptography chapter, and an API-key check is not obviously a "cryptographic operation" | 3/3 runs: CWE-208, no identifier |
| Missing CWE-to-ASVS relationships | **Yes.** ASVS 5.0.0 publishes no CWE mapping (4.0.3 had a CWE column), and SAFE had no other source. Nothing connected CWE-208 to V11.2.4 except the model's recollection | official ASVS 5.0.0 CSV (no CWE column) |
| Mapping attribution or scorer defects | **Scorer: none.** It applies the frozen rule (the exact v1 id) correctly and normalizes the "V" prefix. **SAFE: a real defect.** SAFE's own catalog validation compared identifiers verbatim. The pinned catalog stores `1.2.3` and models write `V1.2.3`, so **every identifier proposed in Stage C was recorded as "unknown"** (47 of 50 AI findings carried proposals), including the correct ones. The score was unaffected, because the scorer normalizes separately. SAFE's records nevertheless showed no validated requirement at all | `ai_findings.requirements_json`: 47 findings with proposals, all `unknown`, none `validated` |
| Legitimate uncertainty over applicability | **Yes, for both items.** h-logic: the frozen answer V2.3.2 requires documented business-logic limits. The model's V2.2.1 ("input is validated to enforce business or functional expectations … ranges") is a defensible mapping for unbounded and negative amounts. V2.3.3 (transactions) fits the race the model also reported. h-compare: whether a "cryptographic operations are constant-time" requirement (L3) governs an API-key equality check is a matter of interpretation. The v1 corpus author judged that it does | official ASVS 5.0.0 text; Stage C responses |

## 3. Conclusions

1. The 38/44 result stands under the frozen rule. It is not rescored, and corpus v1 is not edited, even where an
   alternative answer is defensible. Single-answer ground truth cannot represent several defensible mappings. The
   independent set therefore records acceptable sets, fixed before any response
   (docs/m8-asvs-mapping-evaluation-plan.md).
2. The causes that SAFE controls are the missing authoritative text, the missing relationship source, and the
   validation defect. ADR-0046 addresses all three:
   - candidates are retrieved from the pinned catalog, using the CWE catalog's own descriptions;
   - the requirement text is supplied;
   - the model must cite that text;
   - every selection is validated deterministically;
   - identifiers are canonicalized per catalog.
3. Legitimate uncertainty is not engineered away. The mapping can answer `not_applicable` or `unresolved`, and
   abstentions are reported, never forced into an identifier.
4. The two missed items are now known to the implementer. A rerun on corpus v1 shows regression only; acceptance
   rests on the independent set.

## 4. Retrospective reconciliation and Stage D (2026-12-06)

- `tools/m8_asvs_retro.py` (offline, read-only, on a copy of the Stage C database):
  - original record: SAFE's catalog validation marked all 57 proposed ids (47 of 50 AI findings) unknown;
  - corrected: 57 of 57 are valid ASVS 5.0.0 ids;
  - the scorer, which always normalized the `V` prefix, recomputes 38/44 from the same database: identical.
- Both views are kept. The defect changed stored labels, not any reported score.
- Stage D (docs/m8-stage-d-results.md): `h-compare` is now mapped correctly (V11.2.4); `h-logic` is still mapped to
  V2.2.1/V2.2.3, because V2.3.2 was not among the retrieved candidates. On the independent set the grounded mapping
  reaches 29/30.

