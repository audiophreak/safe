# ADR-0046: Standards-grounded requirement mapping, and a cumulative included-credit ceiling

- **Status:** Accepted for M8 (2026-12-05, under the owner's ASVS remediation assignment)
- **Relates to:** ADR-0016, ADR-0044, ADR-0045; docs/m8-asvs-root-cause.md; docs/m8-asvs-mapping-evaluation-plan.md

## Context

The Stage C ASVS mapping result was 38/44, below the 90 % threshold. Root causes (docs/m8-asvs-root-cause.md):
- the review model named ASVS 5.0.0 identifiers from memory, without the requirement text;
- ASVS 5.0.0 publishes no CWE relationships;
- SAFE's catalog validation compared identifiers verbatim, so every proposed "V1.2.3" was recorded as unknown;
- some items allow more than one defensible mapping.

Separately, SAFE's included-credit ceiling counted consumption only from the latest authorization. A new
authorization for a new manifest would therefore have restarted the owner's USD 40 cumulative ceiling.

## Decision

1. **Identifiers are canonical per catalog** (`standards/mapping.py`, `ID_FORMS`). ASVS accepts `V1.2.3`, `1.2.3`,
   `v5.0.0-1.2.3` and similar forms and validates them against the pinned version. The reviewer's proposals are
   validated this way too. They remain the *recollection baseline* and are never SAFE's final mapping.
2. **Retrieval is deterministic and generic.** For each finding, SAFE ranks the pinned requirements catalog's items
   by BM25 over their text and section titles. The query is the finding's title, description and category, plus the
   pinned CWE catalog's name and description of each claimed CWE.
   - 8 retrieved candidates, plus the reviewer's catalog-valid identifiers, at most 10 in total.
   - These parameters were fixed before any evaluation and are pinned by a test.
   - Nothing names a standard except the identifier-form registry, so the mechanism serves any pinned requirements
     catalog whose items carry text.
3. **Selection by the independent challenge model** (prompt `safe.challenge.v2`, schema `safe.ai.challenge.v2`).
   - The challenge request carries a `standards-candidates` data block with each finding's candidates and their
     authoritative text.
   - The model answers `mapped` (at most 3, each with a verbatim requirement phrase and the relation),
     `not_applicable` or `unresolved`. The prompt names no requirement and no weakness.
   - Reusing the challenge avoids a new phase, route or billing role, and keeps the mapping with a second model.
4. **Validation by SAFE.** A selection is mapped only when all of these hold:
   - its identifier canonicalizes to an item of the pinned catalog version;
   - it was among the candidates sent for that finding;
   - the cited phrase occurs in that requirement's text.

   Anything else is recorded as an unsupported selection with its reason. The finding's record
   (`requirements.grounded`) keeps the status, the mapped requirements, the rejected selections, the candidates
   offered, the model and the challenge unit. Catalog membership alone never makes a mapping.
5. **No forced mapping.** `not_applicable` and `unresolved` are first-class outcomes and are reported. No identifier
   is filled in to raise completeness.
6. **Cumulative ceiling.** `included_credits.ceiling_window_start` records the first authorization under a ceiling.
   - A later authorization (for another manifest) and a re-verification keep it, so consumption since then
     always counts.
   - `tools/m8_credit_setup.py authorize` refuses when the manifest's worst case exceeds what is left.
   - Stage C records without the field keep their window (the authorization time).
7. **Closed stages stay closed.** The Stage C manifest stays frozen at the prompt versions it was authorized with.
   Its sha256 is unchanged, and Stage C refuses to run with later prompts.

## Consequences

- Challenge requests grow by the candidate texts, about 2–3 kB per finding. The mapping uses the existing challenge
  requests, so no request is added.
- Stage C answers (challenge v1) still parse and import. Their findings simply carry no grounded mapping.
- Mapping quality now depends on retrieval recall. That is measured from the recorded candidates (candidate
  retrieval recall), not assumed.
- A change to the mapping prompt, schema, retrieval or validation after the Stage D independent set was frozen
  invalidates that set for acceptance.
