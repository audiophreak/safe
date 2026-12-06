# ADR-0047: Contextual severity rubric for AI findings (CVSS v4.0 base metrics, SAFE-scored)

- **Status:** Accepted for M8 (2026-12-06, under the owner's bounded severity-calibration assignment, closure row 4
  option A)
- **Relates to:** ADR-0016, ADR-0044, ADR-0046; docs/m8-severity-rubric.md; docs/m8-severity-root-cause.md;
  docs/m8-severity-evaluation-plan.md

## Context

On the independent set B, SAFE's final evidence-supported severity agreed exactly with the reference on 16/34 items
(threshold 70 %), and within one level on 34/34. Of the 18 disagreements, 16 rated lower than the reference.

Root cause (docs/m8-severity-root-cause.md): every final severity on set B was the review model's
`proposed_severity`, a free label chosen with no rubric. SAFE gave the model no deployment or threat assumptions and
no definition of severity, and told it that its findings would be recorded as suspected. Scanner severities and
finding attribution did not cause the result. A blind rubric-based assessment of set B also showed that the
reference severities themselves were not reproducible (exact agreement with the author 12/34). That makes reference
reliability part of any new measurement.

## Decision

1. **A registered rubric** (`safe.severity-rubric.v1`, docs/m8-severity-rubric.md):
   - FIRST CVSS v4.0 base metrics, under stated deployment and threat assumptions;
   - severity is defined as the consequence of exploitation if the weakness is real;
   - confidence never lowers or raises it.
2. **The challenge answers the rubric** (prompt `safe.challenge.v3`, schema `safe.ai.challenge.v3`).
   - For each candidate finding, the independent challenge model gives the eleven base metric values with a
     rationale. The prompt names no weakness and nothing from any evaluation set.
   - The answer schema has no score or level field, so the model cannot supply one. The grounded ASVS mapping of
     ADR-0046 is unchanged.
   - Reusing the challenge adds no phase, route, request or billing role.
3. **SAFE derives the severity** (`ai/severity.py`):
   - it validates the values;
   - it builds the vector itself and scores it with `standards/cvss4.py` over the latest imported official FIRST
     tables (never synthetic ones);
   - it maps the score to a level with the CVSS v4.0 bands (`NONE` becomes `info`).
   - If the tables are missing or an answer is incomplete, no rubric severity is derived and the reason is recorded.
4. **Traceability.**
   - Kept apart: the reviewer's `proposed_severity` (unchanged), the rubric assessment (metrics, rationale, model,
     vector, score, level, tables, or the reason none exists) and the final `severity` with its `severity_source`
     (`rubric` or `proposed`).
   - Scanner severities are untouched.
   - Reports carry `severity_basis`.
   - The vector is SAFE's internal severity derivation. It is never stored or reported as the finding's CVSS score;
     `cvss` stays reserved for publisher-supplied vectors.
5. **No effect on evidence.** Severity never changes a status, an evidence class or a confirmation. The confirmed-set
   invariant of the consistency disposition (row 7) is unaffected.

## Consequences

- Severity of AI findings becomes contextual (reachability, privileges, interaction, impact on the system and beyond)
  and comparable across findings, and suspected findings are rated by consequence rather than by doubt.
- The rubric depends on the challenge seeing enough context. It sees the finding's description and the cited
  excerpts (±3 lines), not the whole file; where the material is silent, the stated assumptions apply. This is a
  known limitation.
- AI-proposed severity remains available for comparison and is still reported as a separate measure.
- Earlier sessions have no rubric assessment, so their stored and re-scored severities are unchanged.
- Changing the rubric or the prompt needs a new version.
