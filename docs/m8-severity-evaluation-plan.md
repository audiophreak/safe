# M8 severity calibration: registered evaluation plan (closure row 4, option A)

- **Registered:** 2026-12-06. This is before the implementer read the independent severity set and before any
  corrected severity existed. The rubric, prompt `safe.challenge.v3` and the implementation are committed before the
  set is read.
- **Owner decision (2026-12-06):** one bounded remediation cycle, then a new independent evaluation. Thresholds
  unchanged: final severity **exact ≥ 70 %** and **within one level ≥ 95 %**. No repeated cycles without
  authorization.
- **Method under test:** ADR-0047, rubric `safe.severity-rubric.v1` (docs/m8-severity-rubric.md).

## 1. The independent set `severity-independent-v1`

1. **Authoring.**
   - A context-isolated agent (Claude Sonnet 5.5) worked with only the rubric and a task description. It had no
     access to SAFE's repository, corpus v1, set B, SAFE's prompts or any result.
   - It wrote two synthetic services: `svc-kappa` (Python) and `svc-lambda` (Node.js). Each has a README stating its
     deployment context and 17 planted weaknesses, 34 in total.
   - Required coverage:
     - every level, low to critical;
     - at least 5 authorization weaknesses, 3 open redirects and 3 prototype-pollution or unsafe-merge weaknesses;
     - pairs of the same weakness class whose severity differs by context.
   - For every item the author recorded the eleven base metrics and a rationale, not a bare label.
2. **Blind review.**
   - A separate context-isolated agent of a different model (Claude Fable 5.2) assessed every item.
   - It saw the code, the item locations and descriptions, and the rubric. The author's metrics were removed.
   - SAFE's severity assessor is the challenge model (Claude Opus 5.5), so neither party is that model.
   - No mechanism for a non-Anthropic model is authorized, so cross-family review is not available. This is a
     stated limitation.
3. **Reference levels.** SAFE's calculator scores both vectors with the official FIRST tables.
   - **Agreed:** both levels equal. The reference is that level.
   - **Disputed:** the levels differ. The item goes to the owner's checkpoint with both vectors and rationales.
     - The owner chooses the author's level, the reviewer's level, or exclusion.
     - Owner choices are recorded in the set before any inference.
     - A disputed item the owner leaves undecided is excluded from the acceptance measure and reported separately.
4. **Frozen.**
   - The fixture and the reconciliation are committed with their sha256 before the authorization.
   - The live manifest pins that sha256.
   - Nothing in the set changes after any result exists.

## 2. Measurement (one bounded live stage, "Stage E")

| Set | Purpose | Sessions |
|---|---|---|
| corpus v1 `svc-beta` (owner-reviewed severities) | regression: final severity, ASVS mapping (set A), recall | 1 Deep (pilot) |
| `severity-independent-v1` | independent generalization (acceptance) | 1 Deep per service (2) |

- **Pipeline.** The same pipeline and routes as Stage D:
  - Fable 5.2 for architecture, threat model and review;
  - Opus 5.5 for the challenge, now prompt v3.
- **Attribution.** The registered one-to-one final attribution (docs/m8-evaluation-report.md) is unchanged:
  - the strongest SAFE evidence class wins;
  - a deterministic finding wins over an AI finding at the same class.
- **Acceptance (primary).**
  - Population: set S items that are detected and reference-valid (agreed, or decided by the owner).
  - Measure: SAFE's final severity against the reference level.
  - Pass: **exact ≥ 70 % and within one level ≥ 95 %**, on **at least 20** scored items. Otherwise the criterion is
    not met.

**Reported beside it (never instead of it):**

- under-rating and over-rating counts, and under-rating of High and Critical references;
- per reference level and per weakness category;
- the source of each final severity (rubric, proposal, scanner);
- the reviewer's proposed severity on the same findings (the old method in the same run: a paired comparison);
- the score against the author's levels only and the reviewer's levels only (reference sensitivity);
- disputed and excluded items, listed;
- detection recall on set S (not part of acceptance);
- regression on `svc-beta`: final severity exact and within one level against Stage D's 12/13 and 13/13, grounded
  ASVS mapping against Stage D's 12/13, and recall.

## 3. Rules

- No rubric, prompt, code or reference change after the set is read, and none after any result.
- No retries and no re-runs. A failed or incomplete session is reported as such.
- If the primary measure fails:
  - stop and present the evidence, the limitations and the release implications for an owner decision;
  - no second calibration cycle without authorization.
- The set B measurement (16/34) and every earlier result stay as recorded.
